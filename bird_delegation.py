"""Opt-in, approval-only Bird session certificates. Separate from owner mesh.

Delegated addresses deliberately never enter enrollment or ordinary mailboxes.
New RPCs use the existing authenticated dispatcher and global write lock. This
keeps legacy recipients from silently treating a delegate as a normal contact.
"""
import hashlib
import json
import re
import secrets

from envelope import MID, age, inspect_body, parse, public, require, sign, verified
from device_unregister import fresh

CERT = 'muninn-bird-delegation+jws'
STATUS = 'muninn-bird-status+jws'
PROGRESS = 'muninn-bird-progress-v2+jws'
CHALLENGE_TTL = 300
DEFAULT_TTL = 3600
MAX_TTL = 86400
CAPS = ['ack', 'status', 'text_receive', 'text_send']
FIELDS = {'ver','aud','owner_id','logical_agent','sid','subject_address',
          'subject_signing','subject_recipient','subject_fp','iss','issuer_fp',
          'issuer_epoch','iat','exp','scope','challenge_id','challenge_nonce','jti'}
PIN = re.compile('[0-9a-f]{64}')
RECIPIENT = re.compile('age1pq1[a-z0-9]{100,3000}')


def setup(db):
    db.executescript("""
      CREATE TABLE IF NOT EXISTS bird_issuers(
        owner_id TEXT NOT NULL, address TEXT NOT NULL, pin TEXT NOT NULL,
        epoch INTEGER NOT NULL DEFAULT 0, blocked INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(owner_id,address,pin));
      CREATE TABLE IF NOT EXISTS bird_challenges(
        id TEXT PRIMARY KEY, nonce TEXT NOT NULL UNIQUE, owner_id TEXT NOT NULL,
        sponsor TEXT NOT NULL, sponsor_pin TEXT NOT NULL, epoch INTEGER NOT NULL,
        address TEXT NOT NULL UNIQUE, sid TEXT NOT NULL UNIQUE,
        scope TEXT NOT NULL, expires INTEGER NOT NULL, ttl INTEGER NOT NULL,
        signing TEXT UNIQUE, recipient TEXT UNIQUE, fp TEXT UNIQUE,
        claimed INTEGER, certificate TEXT, cert_jti TEXT UNIQUE,
        issued INTEGER, end_at INTEGER, revoked INTEGER, reason TEXT,
        state TEXT NOT NULL CHECK(state IN ('open','claimed','active','retired')));
      CREATE TABLE IF NOT EXISTS bird_accepts(
        sid TEXT NOT NULL, address TEXT NOT NULL, pin TEXT NOT NULL,
        PRIMARY KEY(sid,address,pin));
      CREATE TRIGGER IF NOT EXISTS bird_sponsor_removed AFTER DELETE ON enrollment BEGIN
        UPDATE bird_issuers SET epoch=epoch+1,blocked=1
          WHERE address=OLD.name AND pin=OLD.fp;
        UPDATE bird_challenges SET revoked=unixepoch(),reason='issuer_removed',state='retired'
          WHERE sponsor=OLD.name AND sponsor_pin=OLD.fp AND revoked IS NULL;
      END;
      CREATE TRIGGER IF NOT EXISTS bird_sponsor_rotated AFTER UPDATE OF fp ON enrollment
        WHEN OLD.fp<>NEW.fp BEGIN
        UPDATE bird_issuers SET epoch=epoch+1,blocked=1
          WHERE address=OLD.name AND pin=OLD.fp;
        UPDATE bird_challenges SET revoked=unixepoch(),reason='issuer_rotated',state='retired'
          WHERE sponsor=OLD.name AND sponsor_pin=OLD.fp AND revoked IS NULL;
      END;
      CREATE TABLE IF NOT EXISTS bird_messages(
        sid TEXT NOT NULL, sender TEXT NOT NULL, recipient TEXT NOT NULL,
        mid TEXT NOT NULL, body BLOB NOT NULL, created INTEGER NOT NULL,
        acked INTEGER, PRIMARY KEY(sid,sender,mid));
      CREATE TRIGGER IF NOT EXISTS bird_owner_detached AFTER DELETE ON owner_devices BEGIN
        UPDATE bird_issuers SET epoch=epoch+1,blocked=1 WHERE address=OLD.name AND pin=OLD.fp;
        UPDATE bird_challenges SET revoked=unixepoch(),reason='issuer_owner_detached',state='retired'
          WHERE sponsor=OLD.name AND sponsor_pin=OLD.fp AND revoked IS NULL;
      END;
      CREATE TRIGGER IF NOT EXISTS bird_retired_ciphertext AFTER UPDATE OF revoked ON bird_challenges
        WHEN NEW.revoked IS NOT NULL BEGIN
        UPDATE bird_messages SET body=x'' WHERE sid=NEW.sid;
      END;
    """)


def has_schema(directory):
    # Check current SQLite state, not a stale per-worker cached boolean. This
    # matters if another worker migrates under the same deployment lock.
    tables={row[0] for row in directory.db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN "
        "('bird_issuers','bird_challenges','bird_accepts','bird_messages')")}
    require(not tables or tables=={'bird_issuers','bird_challenges','bird_accepts','bird_messages'})
    return bool(tables)


def purge(directory,now):
    if not has_schema(directory):
        return
    directory.db.execute("""UPDATE bird_messages SET body=x'' WHERE length(body)>0 AND sid IN
        (SELECT sid FROM bird_challenges WHERE revoked IS NOT NULL OR end_at<=?)""",(now,))


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'))


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def owner_id(directory, name):
    root, _ = directory.account(name)
    return digest(canonical([directory.namespace, 'bird-owner-v1', root]))


def permanent(directory, name, canonical_key=None, *, require_enabled=True):
    row = directory.db.execute('''SELECT e.fp,e.jwk,e.recipient,e.card
        FROM enrollment e WHERE e.name=? AND e.card IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.name=e.name)''',(name,)).fetchone()
    require(row and (not require_enabled or directory.box.settings(name)['enabled']))
    pin,key,recipient,card = row
    require(canonical_key is None or key == canonical_key)
    directory._check_owner_card(name,pin,card,json.loads(key),recipient)
    return dict(address=name,pin=pin,signing=json.loads(key),recipient=recipient,card=card,
                owner_id=owner_id(directory,name))


def exact(data, fields):
    require(type(data) is dict and set(data)==set(fields))


def shortid():
    return secrets.token_hex(16)


def scope_for(directory, peers, owner, sponsor):
    require(type(peers) is list and 1 <= len(peers) <= 8)
    result=[]
    for entry in peers:
        exact(entry, ('address','pin'))
        require(type(entry['address']) is str and type(entry['pin']) is str
                and directory.addresses.fullmatch(entry['address']) and PIN.fullmatch(entry['pin']))
        require(entry['address'] != sponsor)
        peer = permanent(directory,entry['address'])
        require(peer['pin']==entry['pin'] and peer['owner_id']==owner)
        result.append(entry)
    require(len({p['address'] for p in result})==len(result))
    return dict(capabilities=CAPS,peers=sorted(result,key=lambda p:p['address']))


def row_for(directory, id):
    require(type(id) is str and MID.fullmatch(id))
    cur=directory.db.execute('SELECT * FROM bird_challenges WHERE id=?',(id,))
    row=cur.fetchone()
    require(row)
    return dict(zip([description[0] for description in cur.description],row))


def address_reserved(directory, address):
    return has_schema(directory) and directory.db.execute('SELECT 1 FROM bird_challenges WHERE address=?',(address,)).fetchone() is not None

def signer_reserved(directory,key,recipient=None):
    return has_schema(directory) and directory.db.execute('SELECT 1 FROM bird_challenges WHERE signing=? OR recipient=?',
        (canonical(key),recipient)).fetchone() is not None


def issuer_state(directory,row):
    epoch=directory.db.execute('SELECT epoch,blocked FROM bird_issuers WHERE owner_id=? AND address=? AND pin=?',
                              (row['owner_id'],row['sponsor'],row['sponsor_pin'])).fetchone()
    if epoch != (row['epoch'],0):
        return False
    # Paused, removed or rotated sponsor is not a valid trust anchor. Offline
    # client process is different: this only requires the persisted active card.
    try:
        sponsor=permanent(directory,row['sponsor'],require_enabled=False)
        return (sponsor['pin'],sponsor['owner_id'])==(row['sponsor_pin'],row['owner_id'])
    except (ValueError,KeyError):
        return False


def state(directory,row,now):
    if row['revoked'] is not None or not issuer_state(directory,row):
        return 'revoked'
    if row['certificate'] is None:
        return 'expired' if row['expires']<=now else row['state']
    if row['end_at']<=now:
        return 'expired'
    return 'active'


def claims_for(directory,row,iat,exp,jti):
    return dict(ver=1,aud=directory.namespace,owner_id=row['owner_id'],logical_agent='bird',
        sid=row['sid'],subject_address=row['address'],subject_signing=json.loads(row['signing']),
        subject_recipient=row['recipient'],subject_fp=row['fp'],iss=row['sponsor'],
        issuer_fp=row['sponsor_pin'],issuer_epoch=row['epoch'],iat=iat,exp=exp,
        scope=json.loads(row['scope']),challenge_id=row['id'],challenge_nonce=row['nonce'],jti=jti)


def verify_certificate(raw, sponsor_signing, expected):
    cert=verified(parse(raw,CERT),public(sponsor_signing))
    exact(cert,FIELDS)
    require(cert==expected and type(cert['ver']) is int and cert['ver']==1
            and type(cert['iat']) is int and type(cert['exp']) is int
            and type(cert['issuer_epoch']) is int and type(cert['jti']) is str
            and MID.fullmatch(cert['jti']) and 0<cert['exp']-cert['iat']<=MAX_TTL)
    return cert


def challenge(directory,actor,data,now):
    require(type(data) is dict and set(data) in ({'peers'},{'peers','ttl'}))
    ttl=data.get('ttl',DEFAULT_TTL)
    require(type(ttl) is int and 1<=ttl<=MAX_TTL)
    scope=scope_for(directory,data['peers'],actor['owner_id'],actor['address'])
    db=directory.db
    k=(actor['owner_id'],actor['address'],actor['pin'])
    db.execute('INSERT OR IGNORE INTO bird_issuers(owner_id,address,pin) VALUES(?,?,?)',k)
    epoch,blocked=db.execute('SELECT epoch,blocked FROM bird_issuers WHERE owner_id=? AND address=? AND pin=?',k).fetchone()
    require(not blocked)
    # Bound pending and active challenges and creation rate; retain address/key
    # tombstones rather than recycle expired or revoked subjects.
    require(db.execute('SELECT count(*) FROM bird_challenges WHERE expires>? AND certificate IS NULL AND revoked IS NULL',(now,)).fetchone()[0]<128)
    require(db.execute('''SELECT count(*) FROM bird_challenges WHERE owner_id=? AND
        (expires>? OR end_at>?) AND revoked IS NULL''',(actor['owner_id'],now,now)).fetchone()[0]<16)
    require(db.execute('SELECT count(*) FROM bird_challenges WHERE expires>?',(now+CHALLENGE_TTL-60,)).fetchone()[0]<60)
    # Use the same canonical origin parser as enrollment; no label aliases.
    from envelope import origin_host
    address='bird-s-'+secrets.token_hex(12)+'.'+origin_host(directory.namespace)
    directory._available(address,now)
    id,nonce,sid=shortid(),shortid(),shortid()
    db.execute('''INSERT INTO bird_challenges(id,nonce,owner_id,sponsor,sponsor_pin,epoch,address,sid,scope,expires,ttl,state)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,'open')''',
      (id,nonce,*k,epoch,address,sid,canonical(scope),now+CHALLENGE_TTL,ttl))
    return dict(id=id,nonce=nonce,sid=sid,address=address,owner_id=actor['owner_id'],
                sponsor=actor['address'],sponsor_pin=actor['pin'],epoch=epoch,
                scope=scope,expires=now+CHALLENGE_TTL,ttl=ttl,
                aud=directory.namespace,issuer=directory.authority.export_public(as_dict=True),sponsor_card=actor['card'])


def claim(directory,name,key,canonical_key,data,now):
    exact(data, ('id','nonce','sponsor','sponsor_pin','owner_id','recipient','scope'))
    row=row_for(directory,data['id'])
    require(name==row['address'] and row['state']=='open' and row['expires']>now and issuer_state(directory,row))
    require((data['nonce'],data['sponsor'],data['sponsor_pin'],data['owner_id'],data['scope'])==
            (row['nonce'],row['sponsor'],row['sponsor_pin'],row['owner_id'],json.loads(row['scope'])))
    recipient=data['recipient']
    require(type(recipient) is str and RECIPIENT.fullmatch(recipient))
    fresh(directory,key,recipient)
    db=directory.db
    require(not db.execute('SELECT 1 FROM enrollment WHERE name=? OR jwk=? OR recipient=?',(name,canonical_key,recipient)).fetchone())
    require(not db.execute('SELECT 1 FROM bird_challenges WHERE signing=? OR recipient=?',(canonical(key),recipient)).fetchone())
    inspect_body(age('age','-r',recipient))
    from network import fingerprint
    fp=fingerprint(name,key,recipient)
    db.execute('UPDATE bird_challenges SET signing=?,recipient=?,fp=?,claimed=?,state=? WHERE id=?',
               (canonical(key),recipient,fp,now,'claimed',row['id']))
    return dict(id=row['id'],address=name,fingerprint=fp,state='claimed')


def approve(directory,actor,data,now):
    exact(data, ('id','confirmed_fingerprint','decision','certificate'))
    row=row_for(directory,data['id'])
    require(data['decision']=='APPROVE_INDEPENDENTLY_VERIFIED' and data['confirmed_fingerprint']==row['fp'])
    require((actor['address'],actor['pin'],actor['owner_id'])==(row['sponsor'],row['sponsor_pin'],row['owner_id']))
    raw=data['certificate']
    if row['certificate'] is not None:
        # A fresh authenticated RPC may recover the exact lost response,
        # never extend the lease or activate a different signed decision.
        require(state(directory,row,now)=='active' and raw==row['certificate'])
        return dict(id=row['id'],address=row['address'],fingerprint=row['fp'],expires=row['end_at'],certificate=raw)
    require(row['state']=='claimed' and row['expires']>now and issuer_state(directory,row))
    cert=verified(parse(raw,CERT),public(actor['signing']))
    exact(cert,FIELDS)
    require(type(cert['iat']) is int and type(cert['exp']) is int and row['claimed']<=cert['iat']<=now
            and now-cert['iat']<=90 and now<cert['exp']<=cert['iat']+row['ttl'])
    verify_certificate(raw,actor['signing'],claims_for(directory,row,cert['iat'],cert['exp'],cert['jti']))
    require(scope_for(directory,cert['scope']['peers'],row['owner_id'],row['sponsor'])==cert['scope'])
    directory.db.execute('''UPDATE bird_challenges SET certificate=?,cert_jti=?,issued=?,end_at=?,state='active'
      WHERE id=?''',(raw,cert['jti'],cert['iat'],cert['exp'],row['id']))
    return dict(id=row['id'],address=row['address'],fingerprint=row['fp'],expires=cert['exp'],certificate=raw)


def subject(directory,row,name,key):
    require(row['address']==name and row['signing']==canonical(key) and row['fp'] is not None)


def peer(directory,row,actor,accepted=False):
    scope=json.loads(row['scope'])
    require(actor['owner_id']==row['owner_id'] and
            dict(address=actor['address'],pin=actor['pin']) in scope['peers'])
    if accepted:
        require(directory.db.execute('SELECT 1 FROM bird_accepts WHERE sid=? AND address=? AND pin=?',
                                     (row['sid'],actor['address'],actor['pin'])).fetchone())


def status(directory,row,name,pin,nonce,now):
    require(type(nonce) is str and MID.fullmatch(nonce))
    st=state(directory,row,now)
    require(row['certificate'] is not None)
    claims=dict(aud=directory.namespace,requester=name,requester_fp=pin,nonce=nonce,
                id=row['id'],sid=row['sid'],address=row['address'],subject_fp=row['fp'],
                owner_id=row['owner_id'],sponsor=row['sponsor'],sponsor_pin=row['sponsor_pin'],
                issuer_epoch=row['epoch'],certificate_hash=digest(row['certificate']),
                state=st,iat=now,valid_until=min(now+30,row['end_at']) if st=='active' else now+30)
    return dict(proof=sign(directory.authority,STATUS,claims),certificate=row['certificate'])



def progress(directory,row,name,pin,nonce,target,now):
    """Read-only, nonce-bound lifecycle snapshot for one scoped test peer.

    A certificate does not yet exist while the guest waits for sponsor approval.
    Never use this snapshot as an authorization gate: send/receive/ACK still
    require the existing live certificate, current peer pin and explicit accept.
    """
    require(type(nonce) is str and MID.fullmatch(nonce) and type(target) is str
            and row['fp'] is not None)
    scope=json.loads(row['scope'])
    selected=next((p for p in scope['peers'] if p['address']==target),None)
    require(selected is not None)
    st=state(directory,row,now)
    require(st in ('claimed','active','expired','revoked'))
    available=False
    try:
        candidate=permanent(directory,target)
        peer(directory,row,candidate)
        available=True
    except (ValueError,KeyError):
        pass
    accepted=bool(st=='active' and available and directory.db.execute(
        'SELECT 1 FROM bird_accepts WHERE sid=? AND address=? AND pin=?',
        (row['sid'],target,selected['pin'])).fetchone())
    phase={'claimed':'pending','active':'accepted' if accepted else 'approved'}.get(st,st)
    boundary=row['end_at'] if st=='active' else row['expires'] if st=='claimed' else now+30
    claims=dict(ver=2,aud=directory.namespace,requester=name,requester_fp=pin,nonce=nonce,
                id=row['id'],sid=row['sid'],address=row['address'],subject_fp=row['fp'],
                owner_id=row['owner_id'],sponsor=row['sponsor'],sponsor_pin=row['sponsor_pin'],
                issuer_epoch=row['epoch'],challenge_nonce=row['nonce'],challenge_expires=row['expires'],
                ttl=row['ttl'],scope=scope,peer=dict(selected,available=available,accepted=accepted),
                certificate_hash=digest(row['certificate']) if row['certificate'] else None,
                expires=row['end_at'],state=phase,iat=now,valid_until=min(now+30,boundary))
    return dict(proof=sign(directory.authority,PROGRESS,claims),certificate=row['certificate'])


def dispatch(directory,name,key,canonical_key,path,data,now):
    require(directory.options.bird_delegation and type(data) is dict)
    if path=='/delegation/claim':
        return claim(directory,name,key,canonical_key,data,now)
    db=directory.db
    if path=='/delegation/challenge':
        return challenge(directory,permanent(directory,name,canonical_key),data,now)
    if path=='/delegation/revoke-issuer':
        exact(data,('sponsor','pin','decision'))
        actor=permanent(directory,name,canonical_key)
        require(data['decision']=='REVOKE_ISSUER' and type(data['pin']) is str and PIN.fullmatch(data['pin']))
        k=(actor['owner_id'],data['sponsor'],data['pin'])
        require(db.execute('UPDATE bird_issuers SET epoch=epoch+1,blocked=1 WHERE owner_id=? AND address=? AND pin=?',k).rowcount==1)
        db.execute('''UPDATE bird_challenges SET revoked=?,reason='issuer_revoked',state='retired'
          WHERE owner_id=? AND sponsor=? AND sponsor_pin=? AND revoked IS NULL''',(now,*k))
        return dict(revoked=True)
    require('id' in data)
    row=row_for(directory,data['id'])
    guest=name==row['address']
    if guest:
        subject(directory,row,name,key)
        actor=None
        pin=row['fp']
    else:
        actor=permanent(directory,name,canonical_key)
        pin=actor['pin']
    sponsor=actor is not None and (actor['address'],actor['pin'],actor['owner_id'])==(row['sponsor'],row['sponsor_pin'],row['owner_id'])
    if path=='/delegation/pending':
        exact(data,('id',))
        require(sponsor and row['expires']>now and issuer_state(directory,row) and row['state']=='claimed')
        return dict(claims=claims_for(directory,row,now,now+row['ttl'],shortid()),max_ttl=row['ttl'])
    if path=='/delegation/approve':
        require(sponsor)
        return approve(directory,actor,data,now)
    if path=='/delegation/revoke':
        exact(data,('id','fingerprint','decision'))
        require(actor and actor['owner_id']==row['owner_id'] and data['fingerprint']==row['fp']
                and data['decision']=='REVOKE_SESSION')
        db.execute("UPDATE bird_challenges SET revoked=?,reason='owner_revoked',state='retired' WHERE id=? AND revoked IS NULL",(now,row['id']))
        return dict(revoked=True)
    if path=='/delegation/progress-v2':
        exact(data,('id','nonce','peer'))
        if not guest and not sponsor:
            peer(directory,row,actor)
            require(data['peer']==actor['address'])
        return progress(directory,row,name,pin,data['nonce'],data['peer'],now)
    if path=='/delegation/status':
        exact(data,('id','nonce'))
        if not guest and not sponsor:
            peer(directory,row,actor)
        return status(directory,row,name,pin,data['nonce'],now)
    require(state(directory,row,now)=='active')
    if path=='/delegation/end':
        exact(data,('id',))
        require(guest)
        db.execute("UPDATE bird_challenges SET revoked=?,reason='subject_closed',state='retired' WHERE id=?",(now,row['id']))
        return dict(closed=True)
    if not guest:
        peer(directory,row,actor)
    if path=='/delegation/accept':
        exact(data,('id','fingerprint','certificate_hash','decision'))
        require(not guest and data['fingerprint']==row['fp'] and data['certificate_hash']==digest(row['certificate'])
                and data['decision']=='ACCEPT_DELEGATED_TEXT')
        db.execute('INSERT OR IGNORE INTO bird_accepts VALUES(?,?,?)',(row['sid'],name,pin))
        return dict(accepted=True)
    # Message handling admitted only via these new RPCs; no ordinary task,
    # attachment, owner or enrollment routes are reachable by the subject.
    from bird_messages import dispatch as messages
    return messages(directory,row,name,actor,path,data,now)

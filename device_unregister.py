"""Irreversible, pin-bound device removal. The relay never decrypts mail."""
import json
import secrets

from envelope import MID, require, sign

PREVIEW = 'muninn-unregister-preview+jws'
RECEIPT = 'muninn-unregister-receipt+jws'
NOTICES = 'muninn-unregister-notices+jws'


def setup(db):
    db.executescript("""
      CREATE TABLE IF NOT EXISTS unregister_intents(
        id TEXT PRIMARY KEY, actor TEXT NOT NULL, actor_fp TEXT NOT NULL,
        target TEXT NOT NULL, target_fp TEXT NOT NULL, expires INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS unregistered_keys(
        fp TEXT PRIMARY KEY, address TEXT NOT NULL, signer TEXT NOT NULL,
        recipient TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS unregistered_signer ON unregistered_keys(signer);
      CREATE INDEX IF NOT EXISTS unregistered_recipient ON unregistered_keys(recipient);
      CREATE TABLE IF NOT EXISTS unregister_retired_auth(signer TEXT PRIMARY KEY);
      CREATE TABLE IF NOT EXISTS unregister_notices(
        id TEXT, recipient TEXT, recipient_fp TEXT, address TEXT, fp TEXT, removed INTEGER,
        PRIMARY KEY(id,recipient,recipient_fp));
      CREATE INDEX IF NOT EXISTS unregister_notice_owner ON unregister_notices(recipient,recipient_fp);
      CREATE TABLE IF NOT EXISTS unregister_quota_receipts(
        fp TEXT PRIMARY KEY, owner TEXT NOT NULL, source TEXT NOT NULL);
    """)


def fresh(directory, key, recipient):
    require(not directory.db.execute('SELECT 1 FROM bird_challenges WHERE signing=? OR recipient=?',
        (json.dumps(key,sort_keys=True,separators=(',',':')),recipient)).fetchone())
    signer = directory.intros.quotas.signer(key)
    require(not directory.db.execute(
        'SELECT 1 FROM unregistered_keys WHERE signer=? OR recipient=? UNION ALL '
        'SELECT 1 FROM unregister_retired_auth WHERE signer=?',
        (signer,recipient,signer)).fetchone())


def target(directory, actor, actor_fp, address, pin):
    db = directory.db
    require(directory.addresses.fullmatch(address))
    row = db.execute('SELECT jwk,recipient,card FROM enrollment WHERE name=? AND fp=? AND card IS NOT NULL',
                     (address,pin)).fetchone()
    require(row)
    directory._check_owner_card(address,pin,row[2],json.loads(row[0]),row[1])
    if actor != address:
        # Only real, pin-matched cohort membership. Never quota group,
        # contact approval, administrator configuration or session sponsorship.
        require(not db.execute('SELECT 1 FROM sessions WHERE name=?',(actor,)).fetchone())
        require(db.execute('''SELECT 1 FROM owner_devices a JOIN owner_devices b USING(cohort)
            WHERE a.name=? AND a.fp=? AND b.name=? AND b.fp=?''',
            (actor,actor_fp,address,pin)).fetchone())
    else:
        require(actor_fp == pin)
    return row[:2]


def dispatch(directory, actor, actor_fp, path, data, now):
    db = directory.db
    require(db.in_transaction and type(data) is dict)
    base = dict(aud=directory.namespace,address=actor,fingerprint=actor_fp)
    if path == '/device/unregister/notices':
        require(set(data)=={'nonce'} and MID.fullmatch(data['nonce']))
        rows = db.execute('''SELECT id,address,fp,removed FROM unregister_notices
            WHERE recipient=? AND recipient_fp=? ORDER BY removed,id LIMIT 100''',
            (actor,actor_fp)).fetchall()
        notices = [dict(id=i,address=a,fingerprint=p,removed=t) for i,a,p,t in rows]
        return dict(proof=sign(directory.authority,NOTICES,dict(base,nonce=data['nonce'],notices=notices)))
    if path == '/device/unregister/ack':
        require(set(data)=={'ids'} and type(data['ids']) is list and len(data['ids'])<=100
                and all(MID.fullmatch(i) for i in data['ids']))
        db.executemany('DELETE FROM unregister_notices WHERE id=? AND recipient=? AND recipient_fp=?',
                       [(i,actor,actor_fp) for i in data['ids']])
        return dict(acked=True)
    require(set(data)==({'target','fingerprint','nonce'} if path.endswith('/preview') else
                        {'target','fingerprint','intent','confirm'}))
    address,pin = data['target'],data['fingerprint']
    key,recipient = target(directory,actor,actor_fp,address,pin)
    db.execute('DELETE FROM unregister_intents WHERE expires<=?',(now,))
    if path.endswith('/preview'):
        require(MID.fullmatch(data['nonce']))
        intent=secrets.token_hex(16)
        # Only the latest preview of this exact signer/target can be confirmed.
        db.execute('DELETE FROM unregister_intents WHERE actor=? AND target=?',(actor,address))
        db.execute('INSERT INTO unregister_intents VALUES(?,?,?,?,?,?)',
                   (intent,actor,actor_fp,address,pin,now+300))
        return dict(proof=sign(directory.authority,PREVIEW,dict(base,target=address,target_fp=pin,
                    nonce=data['nonce'],intent=intent,expires=now+300)))
    intent=data['intent']
    require(MID.fullmatch(intent) and data['confirm']=='UNREGISTER')
    require(db.execute('''DELETE FROM unregister_intents WHERE id=? AND actor=? AND actor_fp=?
        AND target=? AND target_fp=? AND expires>?''',(intent,actor,actor_fp,address,pin,now)).rowcount==1)
    root,_=directory.account(address)
    group=[n for n, in db.execute('SELECT name FROM owner_devices WHERE cohort=? AND name<>? ORDER BY name',
                                   (root,address))]
    # Include every previously connected peer, in either direction; no broadcast to strangers.
    peers=set(group)
    peers.update(n for n, in db.execute('''SELECT sender FROM contact_state WHERE recipient=? AND approved=1
        UNION SELECT recipient FROM contact_state WHERE sender=? AND approved=1''',(address,address)))
    event=secrets.token_hex(16)
    for peer in peers-{address}:
        row=db.execute('SELECT fp FROM enrollment WHERE name=? AND card IS NOT NULL',(peer,)).fetchone()
        if row:
            db.execute('INSERT INTO unregister_notices VALUES(?,?,?,?,?,?)',(event,peer,row[0],address,pin,now))
    db.execute('INSERT INTO unregistered_keys VALUES(?,?,?,?)',
               (pin,address,directory.intros.quotas.signer(json.loads(key)),recipient))
    auth=db.execute('SELECT auth FROM session_leases WHERE fp=?',(pin,)).fetchone()
    if auth and auth[0]:
        db.execute('INSERT OR IGNORE INTO unregister_retired_auth VALUES(?)',
                   (directory.intros.quotas.signer(json.loads(auth[0])),))
    # Retain accounting for historical invitations, even after deleting a guest.
    receipt=db.execute('SELECT owner,source FROM quota_registrations WHERE guest=?',(address,)).fetchone()
    if receipt:
        permanent=bool(db.execute('SELECT 1 FROM permanent_registrations WHERE guest=?',(address,)).fetchone())
        receipt=(receipt[0],receipt[1] if permanent else 'lease')
        db.execute('INSERT INTO unregister_quota_receipts VALUES(?,?,?)',(pin,*receipt))
        db.execute('DELETE FROM quota_registrations WHERE guest=?',(address,))
        db.execute('DELETE FROM username_invites WHERE link=?',('receipt:'+address,))
        if receipt[1] != 'lease':
            db.execute('INSERT OR IGNORE INTO username_invites VALUES(?,?)',('receipt:retired:'+pin,receipt[0]))
    if group:
        # Retiring a member must not reset the group's invitation budget.
        for table in ('quota_registrations','unregister_quota_receipts','username_invites'):
            db.execute(f'UPDATE {table} SET owner=? WHERE owner=?',(group[0],address))
    # Remove all mail rights/content in the relay, not historical copies already received locally.
    for table in ('envelopes','tasks','chunks','contact_state','owner_edges'):
        db.execute(f'DELETE FROM {table} WHERE sender=? OR recipient=?',(address,address))
    for table in ('policies','connection_settings','wake_tags'):
        db.execute(f'DELETE FROM {table} WHERE recipient=?',(address,))
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='owner_challenges'").fetchone():
        db.execute('DELETE FROM owner_challenges WHERE address=?',(address,))
    db.execute('DELETE FROM owner_requests WHERE device=? OR anchor=?',(address,address))
    db.execute('DELETE FROM owner_intents WHERE device=? OR anchor=?',(address,address))
    db.execute('DELETE FROM unregister_intents WHERE actor=? OR target=?',(address,address))
    db.execute('DELETE FROM unregister_notices WHERE recipient=?',(address,))
    # Revoke outgoing links and pending claims, including reserved transfers.
    links=[i for i, in db.execute('SELECT id FROM links WHERE owner=? AND pin=?',(address,pin))]
    for link in links:
        # Cancel only unactivated reservations attributed to this link.
        pending=[fp for fp, in db.execute('''SELECT fp FROM session_requests WHERE link=?
            UNION SELECT fp FROM invite_registrations WHERE link=?''',(link,link))]
        for candidate in pending:
            db.execute('DELETE FROM transferred WHERE fp=?',(candidate,))
            db.execute('DELETE FROM enrollment WHERE fp=? AND card IS NULL',(candidate,))
        for table in ('session_requests','invite_registrations','session_reentries'):
            db.execute(f'DELETE FROM {table} WHERE link=?',(link,))
        db.execute('DELETE FROM introductions WHERE link=?',(link,))
        db.execute('DELETE FROM short_links WHERE link=?',(link,))
        db.execute('DELETE FROM links WHERE id=?',(link,))
        if directory.personal:
            db.execute('DELETE FROM intro_approvals WHERE id=?',(link,))
    if directory.personal:
        db.execute('DELETE FROM intro_approvals WHERE id IN (SELECT id FROM introductions WHERE guest=?)',(address,))
    db.execute('DELETE FROM introductions WHERE guest=?',(address,))
    db.execute('DELETE FROM session_reentries WHERE name=?',(address,))
    for table in ('sessions','managed_sessions'):
        db.execute(f'DELETE FROM {table} WHERE name=?',(address,))
    for table in ('session_leases','progress_renewals','session_requests','invite_registrations','transferred'):
        db.execute(f'DELETE FROM {table} WHERE fp=?',(pin,))
    db.execute('DELETE FROM quota_agents WHERE name=?',(address,))
    for stale, in db.execute('SELECT fp FROM enrollment WHERE name=? AND card IS NULL',(address,)).fetchall():
        for table in ('session_requests','invite_registrations','transferred'):
            db.execute(f'DELETE FROM {table} WHERE fp=?',(stale,))
    db.execute('DELETE FROM enrollment WHERE name=?',(address,))
    db.execute('DELETE FROM usernames WHERE root=?',(pin,))
    if not group:
        db.execute('DELETE FROM usernames WHERE root=?',(root,))
    return dict(proof=sign(directory.authority,RECEIPT,dict(base,target=address,target_fp=pin,
                intent=intent,removed=now,event=event)))

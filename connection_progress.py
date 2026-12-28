"""Nonce-bound, read-only connection evidence (no approval or renewal)."""
import re

from envelope import MID, require, sign

TYPE = 'muninn-connection-progress+jws'


def snapshot(directory, name, pin, session, data, now):
    db = directory.db
    require(type(data) is dict and set(data)=={'nonce','checks'}
            and type(data['nonce']) is str and MID.fullmatch(data['nonce'])
            and type(data['checks']) is list and len(data['checks'])<=20)
    # Only relationships scoped to the authenticated identity and exact pin.
    pairs = []
    for ident, anchor, anchor_fp, device, claim_fp, expires, state, cohort, username in db.execute('''
        SELECT id,anchor,anchor_fp,device,claim_fp,expires,state,cohort,username FROM owner_intents
        WHERE (anchor=? AND anchor_fp=?) OR (device=? AND claim_fp=?)
        ORDER BY expires DESC LIMIT 100''',(name,pin,name,pin)):
        peer, peer_pin = (device,claim_fp) if anchor==name else (anchor,anchor_fp)
        if state in ('open','claimed') and expires<=now:
            state='expired'
        elif state in ('open','claimed') and (not db.execute(
                'SELECT 1 FROM enrollment WHERE name=? AND fp=? AND card IS NOT NULL',(anchor,anchor_fp)).fetchone()
                or directory._owner_scope(anchor)!=cohort or directory.account(anchor)[1]!=username
                or not directory.box.settings(anchor)['enabled']):
            state='failed'
        elif state=='claimed':
            # Pending only while the original keyed request and both cards remain eligible.
            live=db.execute('''SELECT 1 FROM owner_requests r
                JOIN enrollment a ON a.name=r.anchor AND a.fp=r.anchor_fp AND a.card IS NOT NULL
                JOIN enrollment d ON d.name=r.device AND d.fp=r.device_fp AND d.card IS NOT NULL
                JOIN owner_intents i ON i.request_ref=r.ref
                WHERE i.id=? AND r.cohort IS i.cohort AND r.expires>?''',(ident,now)).fetchone()
            if (not live or not directory.box.settings(anchor)['enabled'] or
                    not directory.box.settings(device)['enabled'] or
                    directory._owner_scope(anchor)!=cohort or
                    not directory.account(device)[1].startswith('auto-')):
                state='failed'
        pairs.append(dict(id=ident,peer=peer,fingerprint=peer_pin,state=state,expires=expires,kind='intent'))
    # Legacy directional owner requests don't retain a rejection receipt.
    for device, device_fp, anchor, anchor_fp, expires, cohort in db.execute('''
        SELECT device,device_fp,anchor,anchor_fp,expires,cohort FROM owner_requests
        WHERE ((anchor=? AND anchor_fp=?) OR (device=? AND device_fp=?))
        AND NOT EXISTS(SELECT 1 FROM owner_intents i WHERE i.request_ref=owner_requests.ref)
        ORDER BY expires DESC LIMIT 100''',(name,pin,name,pin)):
        peer, peer_pin = (device,device_fp) if anchor==name else (anchor,anchor_fp)
        current=all(db.execute('SELECT 1 FROM enrollment WHERE name=? AND fp=? AND card IS NOT NULL',(n,f)).fetchone()
                    for n,f in ((device,device_fp),(anchor,anchor_fp)))
        eligible=current and directory._owner_scope(anchor)==cohort and directory.account(device)[1].startswith('auto-')
        eligible=eligible and all(directory.box.settings(n)['enabled'] for n in (device,anchor))
        pairs.append(dict(id=None,peer=peer,fingerprint=peer_pin,
                          state=('expired' if expires<=now else 'claimed' if eligible else 'failed'),expires=expires,kind='request'))
    # Invitation ledger stage is explicitly not a peer-attested PONG.
    for owner,owner_fp,guest,guest_fp,expires,stage in db.execute('''
        SELECT l.owner,l.pin,i.guest,i.fp,l.expires,i.stage FROM introductions i
        JOIN links l ON i.link=l.id WHERE (l.owner=? AND l.pin=?) OR (i.guest=? AND i.fp=?)
        ORDER BY l.expires DESC LIMIT 100''',(name,pin,name,pin)):
        peer, peer_pin = (guest,guest_fp) if owner==name else (owner,owner_fp)
        state='expired' if expires<=now and stage in ('waiting','registered','pending') else stage
        pairs.append(dict(id=None,peer=peer,fingerprint=peer_pin,state=state,expires=expires,kind='invitation'))
    members=directory.owner_members(name,now)
    peer_names=set(members)-{name}
    peer_names.update(r[0] for r in db.execute('''SELECT sender FROM contact_state
         WHERE recipient=? AND approved=1''',(name,)))
    roster=[]
    for peer in sorted(peer_names):
        if peer==name: continue
        row=db.execute('''SELECT e.fp,e.jwk,e.recipient,e.card,s.owner_fp,s.owner_jwk,s.expires
              FROM enrollment e LEFT JOIN sessions s USING(name)
              WHERE e.name=? AND e.card IS NOT NULL''',(peer,)).fetchone()
        if not row: continue
        fp,key,recipient,card,owner,manager,expires=row
        import json
        directory._check_owner_card(peer,fp,card,json.loads(key),recipient)
        active=directory.box.settings(peer)['enabled'] and (owner is None or
                       directory.session_active(owner,manager,expires,fp,now))
        own_edge=directory.box.approved(name,peer)
        peer_edge=directory.box.approved(peer,name)
        roster.append(dict(peer=peer,fingerprint=fp,owner=peer in members,
                           local=own_edge,remote=peer_edge,active=bool(active)))
    # The relay never sees encrypted message content. It certifies only the two
    # exact delivery receipts; the client must separately verify PING/PONG.
    receipts=[]
    known={r['peer']:r for r in roster}
    for item in data['checks']:
        require(type(item) is dict and set(item)=={'peer','ping','pong'}
                and type(item['peer']) is str and type(item['ping']) is str
                and directory.addresses.fullmatch(item['peer']) and item['peer']!=name
                and MID.fullmatch(item['ping']) and (item['pong'] is None or
                    type(item['pong']) is str and MID.fullmatch(item['pong'])))
        peer=item['peer']
        def acked(sender,recipient,mid):
            return bool(db.execute('''SELECT 1 FROM envelopes WHERE sender=? AND recipient=?
                AND mid=? AND body IS NULL AND pending=0 AND retired=0 AND expires>?''',
                (sender,recipient,mid,now)).fetchone())
        # Never return an unrelated message receipt even for a valid signed request.
        matched=known.get(peer)
        receipts.append(dict(**item,ping_ack=bool(matched and acked(name,peer,item['ping'])),
                            pong_ack=bool(matched and item['pong'] and acked(peer,name,item['pong']))))
    lease=dict(kind='permanent')
    if session:
        row=db.execute('''SELECT s.started,r.renewed FROM session_leases s
             LEFT JOIN progress_renewals r USING(fp) WHERE s.fp=?''',(pin,)).fetchone()
        lease=dict(kind='session',expires=session[2],limit=row[0]+7*86400 if row else None,
                   last_renewal=row[1] if row else None)
    claims=dict(aud=directory.namespace,address=name,fingerprint=pin,nonce=data['nonce'],
                checked_at=now,enabled=directory.box.settings(name)['enabled'],
                pairs=pairs,roster=roster,lease=lease,receipts=receipts)
    return dict(proof=sign(directory.authority,TYPE,claims))

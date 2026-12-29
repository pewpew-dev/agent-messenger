"""Ciphertext-only scoped delivery for opt-in delegates.

The separate mailbox is deliberate: legacy clients cannot fetch a delegate's
card or infer ordinary contact/owner-task authority. A capable recipient must
explicitly accept its exact signed certificate hash first.
"""
import base64
from envelope import MID, inspect_body, require, sign


def dispatch(directory,row,name,actor,path,data,now):
    from bird_delegation import exact, peer, permanent
    db=directory.db
    sid=row['sid']
    guest=actor is None
    def checked(other):
        if guest:
            candidate=permanent(directory,other)
            peer(directory,row,candidate,accepted=True)
        else:
            peer(directory,row,actor,accepted=True)
            require(other==row['address'])
    if path=='/delegation/card':
        exact(data,('id','peer'))
        checked(data['peer'])
        if guest:
            return dict(card=permanent(directory,data['peer'])['card'])
        import json
        # Card lives only in the capable delegation response; ordinary
        # /card/ refuses this address. Certificate verification is mandatory.
        return dict(card=sign(directory.authority,'postbox-card+jws',
          dict(address=row['address'],aud=directory.namespace,
               signing=json.loads(row['signing']),recipient=row['recipient'],
               routes=[dict(kind='relay',target='local',priority=10)])))
    if path=='/delegation/send':
        exact(data,('id','peer','mid','body'))
        checked(data['peer'])
        require(type(data['mid']) is str and MID.fullmatch(data['mid']))
        raw=base64.b64decode(data['body'],validate=True)
        inspect_body(raw)
        old=db.execute('SELECT recipient,body FROM bird_messages WHERE sid=? AND sender=? AND mid=?',
                       (sid,name,data['mid'])).fetchone()
        if old:
            require(old==(data['peer'],raw))
        else:
            # Bound both total and unacknowledged ciphertext in one lease.
            require(db.execute('SELECT count(*) FROM bird_messages WHERE sid=?',(sid,)).fetchone()[0]<256)
            require(db.execute('SELECT count(*) FROM bird_messages WHERE sid=? AND recipient=? AND acked IS NULL',
                               (sid,data['peer'])).fetchone()[0]<32)
            db.execute('INSERT INTO bird_messages VALUES(?,?,?,?,?,?,NULL)',(sid,name,data['peer'],data['mid'],raw,now))
        return dict(accepted=data['mid'])
    if path=='/delegation/inbox':
        exact(data,('id',))
        if not guest:
            peer(directory,row,actor,accepted=True)
        items=[]
        for sender,mid,body in db.execute('''SELECT sender,mid,body FROM bird_messages
            WHERE sid=? AND recipient=? AND acked IS NULL ORDER BY created,mid''',(sid,name)):
            try:
                checked(sender)
            except (ValueError,KeyError):
                continue
            items.append(dict(sender=sender,mid=mid,body=base64.b64encode(body).decode('ascii')))
        return dict(messages=items)
    if path in ('/delegation/ack','/delegation/receipt'):
        exact(data,('id','peer','mid'))
        checked(data['peer'])
        require(type(data['mid']) is str and MID.fullmatch(data['mid']))
        if path=='/delegation/ack':
            sender,recipient=data['peer'],name
        else:
            sender,recipient=name,data['peer']
        msg=db.execute('SELECT acked FROM bird_messages WHERE sid=? AND sender=? AND recipient=? AND mid=?',
                       (sid,sender,recipient,data['mid'])).fetchone()
        require(msg is not None)
        if path=='/delegation/ack':
            db.execute('UPDATE bird_messages SET acked=coalesce(acked,?) WHERE sid=? AND sender=? AND mid=?',
                       (now,sid,sender,data['mid']))
            return dict(acked=data['mid'])
        return dict(mid=data['mid'],status='acknowledged' if msg[0] is not None else 'sent')
    raise ValueError('invalid delegation route')

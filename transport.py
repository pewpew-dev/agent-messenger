"""Opaque envelope delivery. Routes name locally configured adapters, never URLs."""
import base64
from typing import Protocol


class Transport(Protocol):
    def send(self, recipient: str, mid: str, body: bytes) -> dict: ...
    def receive(self) -> list: ...
    def ack(self, sender: str, mid: str) -> dict: ...


class EmailDoorbell(Protocol):
    """Design only: notify a configured mailbox without message content."""
    def ring(self, mailbox_alias: str) -> None: ...


class GitHubDoorbell(Protocol):
    """Design only: notify a configured repository without message content."""
    def ring(self, repository_alias: str) -> None: ...


class SelfHostedRelay:
    """Use the device's authenticated relay connection, not card-supplied hosts."""
    def __init__(self, api):
        self.api = api

    def send(self, recipient, mid, body, *, parts=0, before_post=None):
        payload = dict(recipient=recipient, mid=mid, **({'parts':parts} if parts else {}),
                       body=base64.b64encode(body).decode('ascii'))
        if before_post is not None:
            return self.api('/envelopes', payload, before_post=before_post)
        return self.api('/envelopes', payload)

    def receive(self):
        return self.api('/inbox')

    def ack(self, sender, mid):
        return self.api('/ack', dict(sender=sender, mid=mid))


def select_transport(routes, adapters):
    """Choose the first configured delivery route; doorbells never carry envelopes."""
    for route in routes:
        if route['kind'] == 'relay' and route['target'] in adapters:
            return adapters[route['target']]
    raise ValueError('no configured envelope transport')

import json
import unittest
import tempfile
import os
from pathlib import Path
from unittest.mock import patch
from interview_memory import interview_memory
from connection_interview import connection_interview


class ConnectionInterviewTests(unittest.TestCase):
    def test_all_flows(self):
        for flow, expected, starter in [
            ('first', dict(role='work',poll='5',receive='metadata',reply='confirm',work='read',starter='inbox'), '받은 소식 정리'),
            ('add', dict(role='coordination',division='specialist',work='keep',poll='manual',starter='split'), '작업 분담 정리'),
            ('external', dict(relation='friend',sharing='joint',starter='meet',checkin='off'), '만남 후보 모아두기'),
        ]:
            with self.subTest(flow=flow):
                answers = {}
                for key in expected:
                    step = connection_interview(dict(flow=flow,answers=answers))
                    self.assertEqual(step['key'],key)
                    self.assertEqual(sum(o['number']==0 for o in step['options']),1)
                    answers[key]=expected[key]
                final = connection_interview(dict(flow=flow,answers=answers))
                self.assertEqual(final['localPreferences'], expected)
                self.assertEqual(final['starter'],starter)
                self.assertEqual(final['phase'],'complete')
                self.assertIn('자격증명·결제·삭제·외부 공개',final['boundary'])
    def test_known_defaults_invalid(self):
        self.assertEqual(connection_interview({})['key'],'flow')
        self.assertEqual(connection_interview({'flow':'keep'})['phase'],'cancelled')
        self.assertEqual(connection_interview({'flow':'external','answers':{'relation':'colleague','sharing':'keep'}})['key'],'starter')
        for bad in [{'flow':'external','answers':{'relation':'colleague','starter':'watch'}},
                    {'flow':'first','answers':{'work':'admin'}},{'flow':'bad'}, {'flow':'first','answers':{'role':'secret text'}}]:
            with self.assertRaises(ValueError): connection_interview(bad)
        self.assertIsNone(connection_interview({'flow':'external','answers':dict.fromkeys(('relation','sharing','starter','checkin'),'keep')})['starter'])

    def test_local_memory_scope_and_private_mode(self):
        with tempfile.TemporaryDirectory() as home, patch.dict(os.environ, {'HOME':home}):
            scope={'device':'example-agent','deviceFingerprint':'c'*64,'peerFingerprint':'a'*64}
            answers=dict(relation='friend',sharing='joint',starter='meet',checkin='off')
            self.assertEqual(interview_memory('external',scope,'load')['localPreferences'],{})
            self.assertFalse((Path(home)/'.muninn-interview').exists())
            with self.assertRaises(ValueError):
                interview_memory('external',scope,'save',{'relation':'friend'})
            with self.assertRaises(ValueError):
                interview_memory('external',{'device':'example-agent'},'save',answers)
            self.assertEqual(interview_memory('external',scope,'save',answers)['phase'],'saved')
            root=Path(home)/'.muninn-interview'
            self.assertEqual(root.stat().st_mode & 0o777,0o700)
            for f in root.iterdir():self.assertEqual(f.stat().st_mode & 0o777,0o600)
            stored={k:v for k,v in answers.items() if k!='starter'}
            skipped=dict.fromkeys(answers,'keep')
            self.assertEqual(interview_memory('external',scope,'save',skipped)['localPreferences'],stored)
            self.assertEqual(interview_memory('external',scope,'load')['localPreferences'],stored)
            self.assertEqual(interview_memory('external',{**scope,'peerFingerprint':'b'*64},'load')['localPreferences'],{})
            self.assertEqual(interview_memory('external',{**scope,'device':'other-agent'},'load')['localPreferences'],{})
            self.assertEqual(interview_memory('external',{**scope,'deviceFingerprint':'d'*64},'load')['localPreferences'],{})
            self.assertFalse((Path(home)/'.muninn-portable').exists())
            f=next(root.iterdir());f.unlink()
            unrelated=Path(home)/'synthetic-unrelated';unrelated.write_text('preserve')
            f.symlink_to(unrelated)
            with self.assertRaises(ValueError):interview_memory('external',scope,'save',answers)
            self.assertEqual(unrelated.read_text(),'preserve')


if __name__ == '__main__':
    unittest.main()

"""Local-only connection questionnaire, no device or relay operations."""
import json
from pathlib import Path

DATA = json.loads(Path(__file__).with_suffix('.json').read_text(encoding='utf8'))


def connection_interview(value):
    if not isinstance(value, dict) or set(value) - {'flow', 'answers'}:
        raise ValueError('invalid interview input')
    flow, answers = value.get('flow'), value.get('answers', {})
    if not isinstance(answers, dict):
        raise ValueError('invalid interview answers')
    base = {'page': 'interview', 'boundary': DATA['boundary']}

    def question(key, text, options):
        return {**base, 'phase': 'question', 'key': key, 'text': text, 'default': 'keep',
                'options': [{**o, 'number': 0 if o['id'] == 'keep' else i+1}
                            for i, o in enumerate(options)]}

    if flow is None and 'flow' not in value:
        if answers:
            raise ValueError('choose connection kind first')
        return question('flow', '어떤 연결을 준비할까요?', [
            {'id': 'first', 'label': '기본 연결 (최초 등록)'},
            {'id': 'add', 'label': '내 에이전트 추가'},
            {'id': 'external', 'label': '다른 사용자 연결'}, {'id': 'keep', 'label': '지금처럼 유지 / 종료'}])
    if flow == 'keep' and not answers:
        return {**base, 'phase': 'cancelled', 'text': '인터뷰를 건너뛰었습니다. 기존 설정은 변경하지 않습니다.'}
    if not isinstance(flow, str) or flow not in DATA['flows']:
        raise ValueError('invalid connection kind')
    questions = []
    for q in DATA['flows'][flow]:
        options = q.get('options')
        if options is None:
            relation = answers.get('relation', 'keep')
            options = q['byRelation'].get(relation, []) if isinstance(relation, str) else []
        questions.append({**q, 'options': options})
    for key, choice in answers.items():
        if not isinstance(choice, str) or not any(
                q['key'] == key and any(o['id'] == choice for o in q['options']) for q in questions):
            raise ValueError('invalid choice')
    for q in questions:
        if q['key'] not in answers:
            return {**question(q['key'], q['text'], q['options']), 'flow': flow}
    starter = next(o for q in questions if q['key'] == 'starter' for o in q['options'] if o['id'] == answers['starter'])
    return {**base, 'phase': 'complete', 'flow': flow,
            'text': '인터뷰 완료. 이 선택은 현재 연결의 로컬 선호로만 유지하세요.',
            'localPreferences': answers, 'starter': None if starter['id'] == 'keep' else starter['label']}


def known_preferences(flow, answers):
    return [dict(field=q['text'],label=next(o['label'] for o in q['options'] if o['id']==answers[q['key']]))
            for q in DATA['flows'][flow] if q['key']!='starter' and q['key'] in answers]


def cli(args):
    import sys
    try:
        if args:
            raise ValueError('unexpected arguments')
        raw = sys.stdin.buffer.read(8193)
        if len(raw) > 8192:
            raise ValueError('input too long')
        value = json.loads(raw.decode('utf8') or '{}')
        if isinstance(value, dict) and 'operation' in value:
            from interview_memory import interview_memory
            if set(value) - {'flow','scope','operation','answers'}:
                raise ValueError('invalid memory input')
            result = interview_memory(**value)
        else:
            result = connection_interview(value)
        result['numbered'] = '\n'.join([result['text'], *(f"{k['field']} {k['label']}" for k in result.get('known', [])), *(
            f"{o['number']}. {o['label']}" for o in result.get('options', [])),
            *(['선택한 시작 작업: ' + (result['starter'] or '없음')] if result['phase'] == 'complete' else []),
            result.get('boundary','로컬 선호 전용. 상대에게 전달하지 않습니다.')])
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except (ValueError, OSError, UnicodeError, TypeError, KeyError, AttributeError):
        print('Muninn: invalid interview input', file=sys.stderr)
        return 1

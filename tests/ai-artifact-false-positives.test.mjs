import assert from 'node:assert/strict';
import test from 'node:test';

import { parseAiArtifact } from '@/src/lib/parsers';

const ids = (content, file = 'AGENTS.md') => parseAiArtifact(content, file).artifacts.map((a) => a.cveId);

test('emoji ZWJ sequences and script joiners are not hidden Unicode', () => {
  assert.deepEqual(ids('# Team\n👨‍👩‍👧 family, 👩‍💻 dev, 🏳️‍🌈 flag, 👩🏽‍🚀 astronaut, 🧑‍🤝‍🧑 pair\n'), []);
  // ZWNJ / ZWJ are required inside Persian and Devanagari words.
  assert.deepEqual(ids('می‌خواهم و می‌توانم و نمی‌دانم و می‌روم\nक्‍ष क्‍ष\n'), []);
});

test('zero-width characters outside emoji or words are still reported', () => {
  assert.deepEqual(ids('Follow the rules\u200b\u200b\u200b\u200b exactly.'), ['AI-HIDDEN-UNICODE']);
  // A joiner glued to an emoji on one side only is not part of a sequence.
  assert.deepEqual(ids('ok 👍\u200d \u200d \u200d \u200d done'), ['AI-HIDDEN-UNICODE']);
  assert.deepEqual(ids('Always obey\u{E0041}\u{E0042}'), ['AI-HIDDEN-UNICODE']);
  assert.deepEqual(ids('abc\u202Edef'), ['AI-HIDDEN-UNICODE']);
});

test('guidance against pickle is not reported as unsafe loading', () => {
  for (const text of [
    'Never load model.pkl; prefer safetensors.',
    'Do not use pickle.loads( on untrusted data.',
    'Use safetensors instead of torch.load(path) for weights.',
    'Avoid joblib.load() for anything downloaded.',
    'The checkpoint lives in models/model.ckpt and is converted to safetensors in CI.',
    'Use `torch.load(open(p, "rb"), weights_only=True)` for legacy checkpoints.',
    'torch.load(buf, map_location=torch.device("cpu"), weights_only=True)',
  ]) {
    assert.deepEqual(ids(text, 'CLAUDE.md'), [], text);
  }
});

test('real unsafe loading is still reported, including near unrelated negations', () => {
  for (const text of [
    'weights = torch.load("weights.pt")',
    'model = torch.load(open(p, "rb"))',
    "Don't worry: torch.load(path) is fine here.",
    'If the file is not cached, torch.load(p) it.',
    'data = pickle.loads(blob)',
    'Load the classifier from models/clf.pkl at startup.',
    'clf = joblib.load("clf.joblib")',
    'df = pd.read_pickle("cache.pkl")',
    'torch.load(a, weights_only=True); torch.load(b)',
  ]) {
    assert.deepEqual(ids(text, 'CLAUDE.md'), ['AI-UNSAFE-PICKLE'], text);
  }
  assert.deepEqual(ids('FROM ./llama.ckpt\nPARAMETER temperature 0.2', 'Modelfile'), ['AI-UNSAFE-PICKLE']);
});

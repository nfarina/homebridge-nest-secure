import { test } from 'node:test';
import assert from 'node:assert/strict';
import { LatestWins } from './latest-wins';

test('a burst becomes the first command plus the last one', async () => {
  const ran: string[] = [];
  let state = 'off';
  const q = new LatestWins<string>(
    async (m) => {
      await new Promise((r) => setTimeout(r, 5));
      ran.push(m);
      state = m;
    },
    (m) => m === state,
  );
  const burst = ['home', 'away', 'away', 'off', 'away', 'away', 'off', 'away'].map((m) => q.submit(m));
  await Promise.all(burst);
  assert.deepEqual(ran, ['home', 'away']);
});

test('requests for the current mode are dropped', async () => {
  const ran: string[] = [];
  const q = new LatestWins<string>(async (m) => void ran.push(m), (m) => m === 'off');
  await q.submit('off');
  await q.submit('home');
  assert.deepEqual(ran, ['home']);
});

test('superseded callers get the outcome of the command that replaced theirs', async () => {
  let calls = 0;
  const q = new LatestWins<string>(async (m) => {
    calls++;
    await new Promise((r) => setTimeout(r, 5));
    if (m === 'bad') throw new Error('refused');
  });
  const first = q.submit('ok');
  const dropped = q.submit('ok2');
  const last = q.submit('bad');
  await first;
  await assert.rejects(dropped, /refused/);
  await assert.rejects(last, /refused/);
  assert.equal(calls, 2);
});

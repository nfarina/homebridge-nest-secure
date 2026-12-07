import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encodeCustomCommand, encodeNotification, mergeTrait, parseNotification, parseSubscribeRequest, encodeSubscribeRequest } from './wdm';
import { decode, encode, field, tlv } from './tlv';

test('arm command args match the encoding the real Guard accepted (NSR _build_arm_command_args_hex)', () => {
  const user = Buffer.alloc(10);
  user.writeUInt16LE(2, 0);
  user.writeBigUInt64LE(0x1122334455667788n, 2);
  const args = tlv.struct(null, [tlv.uint(1, 3), tlv.struct(2, [tlv.uint(1, 4), tlv.bytes(2, user)])]);
  assert.equal(Buffer.from(encode(args)).toString('hex'), '1524010335022401043002' + '0a' + user.toString('hex') + '1818');
});

test('custom command request carries path [profile, schema version], command type and args under tag 20', () => {
  const req = decode(encodeCustomCommand(0x18b4300000123456n, 0x235a0303, 5, 1, [tlv.uint(1, 2)]));
  const inst = (field(req, 1)!.value as ReturnType<typeof decode>[])[0];
  assert.equal(field(inst, 1)!.value, 0x18b4300000123456n);
  assert.deepEqual((field(inst, 2)!.value as ReturnType<typeof decode>[]).map((e) => e.value), [0x235a0303n, 5n]);
  assert.equal(field(req, 2)!.value, 1n);
  assert.equal(field(field(req, 20)!, 1)!.value, 2n);
});

test('subscribe request round-trips our live trait list', () => {
  const parsed = parseSubscribeRequest(encodeSubscribeRequest(0x1001n, [0x235a0303, 0x17]));
  assert.equal(parsed.subscriptionId, 0x1001n);
  assert.deepEqual(parsed.paths.map((p) => p.profileId), [0x235a0303, 0x17]);
});

test('Guard notification decodes path [profile, schema version] and data (real Guard layout)', () => {
  // Shape of a real SecurityArmTrait notification: {1: sub, 10: [{1: path{1: {2: [profile, ver], 1: res}}, 2: ver, 10: data}]}
  const el = tlv.struct(null, [
    tlv.path(1, [tlv.struct(1, [tlv.array(2, [tlv.uint(null, 0x235a0303), tlv.uint(null, 5)]), tlv.uint(1, 0x18b4300000123456n)])]),
    tlv.uint(2, 7n),
    tlv.struct(10, [tlv.uint(1, 3), tlv.uint(3, 2)]),
  ]);
  const n = parseNotification(encode(tlv.struct(null, [tlv.uint(1, 0x1001), tlv.array(10, [el])])));
  assert.equal(n.dataElements[0].profileId, 0x235a0303);
  assert.equal(n.dataElements[0].schemaVersion, 5);
  assert.equal(n.dataElements[0].resourceId, 0x18b4300000123456n);
  assert.equal(field(n.dataElements[0].data!, 3)!.value, 2n);
});

test('a partial notification replaces only its field of the stored trait', () => {
  const base = tlv.struct(10, [tlv.array(1, []), tlv.array(2, []), tlv.array(3, [])]);
  const entry = tlv.struct(null, [tlv.uint(1, 1), tlv.uint(2, 0x18b4300000123456n)]);
  const payload = encodeNotification(1n, [
    tlv.struct(null, [
      tlv.path(1, [tlv.struct(1, [tlv.array(2, [tlv.uint(null, 0x235a0306), tlv.uint(null, 2)])]), tlv.null(2)]),
      tlv.uint(2, 7),
      tlv.array(10, [entry]),
    ]),
  ]);
  const [el] = parseNotification(payload).dataElements;
  assert.deepEqual(el.subPath, [2]);
  const merged = mergeTrait(base, el.subPath, el.data!);
  const list2 = field(merged, 2);
  assert.equal(list2?.type === 'array' && list2.value.length, 1);
  assert.equal(field(merged, 1)?.type, 'array');
  assert.equal(mergeTrait(base, [], el.data!), el.data);
});

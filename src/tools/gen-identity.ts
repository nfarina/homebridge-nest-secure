/**
 * Create a new service identity (CA, endpoint certificates, access token) for the plugin.
 *
 *   node dist/tools/gen-identity.js <dir>
 *
 * Point the plugin's identityDir and enroll.js --identity at <dir>. Keep it private: whoever has
 * ca.key.weave or access-token.key.weave can impersonate your Guard's service.
 */
import { generateIdentity, writeIdentity } from '../enroll/identity';

const dir = process.argv[2];
if (!dir) {
  console.error('usage: gen-identity <dir>');
  process.exit(2);
}
try {
  const id = generateIdentity();
  writeIdentity(dir, id);
  console.log(`Created a service identity in ${dir} (CA id ${id.ca.id.toString(16).padStart(16, '0')}).`);
} catch (e) {
  console.error(`FAILED: ${(e as Error).message}`);
  process.exit(1);
}

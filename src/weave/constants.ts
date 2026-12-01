/** Weave protocol constants (OpenWeave e3c8ca3d). Profile ids confirmed in NSR logs against a real Guard. */

export const NEST_VENDOR = 0x235a;

export const Profile = {
  Common: 0x00000000,
  Security: 0x00000004,
  FabricProvisioning: 0x00000005,
  NetworkProvisioning: 0x00000003,
  DeviceControl: 0x00000006,
  DeviceDescription: 0x0000000e,
  ServiceDirectory: 0x00000010,
} as const;

/** Common profile message types and status codes (CommonProfile.h). */
export const CommonMsg = { StatusReport: 1 } as const;
export const CommonStatus = {
  Success: 0x0000,
  BadRequest: 0x0010,
  UnsupportedMessage: 0x0011,
  AccessDenied: 0x0014,
  InternalServerProblem: 0x0020,
} as const;

/** Security profile (WeaveSecurity.h). */
export const SecurityMsg = {
  CASEBeginSessionRequest: 10,
  CASEBeginSessionResponse: 11,
  CASEInitiatorKeyConfirm: 12,
  CASEReconfigure: 13,
  KeyError: 101,
} as const;
export const SecurityStatus = {
  AuthenticationFailed: 8,
  UnsupportedCASEConfiguration: 9,
  UnsupportedCertificate: 10,
  KeyConfirmationFailed: 6,
} as const;
export const SecurityTag = {
  WeaveCertificate: 1,
  EllipticCurvePrivateKey: 2,
  CASECertificateInformation: 7,
  CASESignature: 8,
} as const;

export const CASEConfig = {
  Config1: ((NEST_VENDOR << 16) | 1) >>> 0, // SHA-1 / HKDF-SHA1
  Config2: ((NEST_VENDOR << 16) | 2) >>> 0, // SHA-256 / HKDF-SHA256
} as const;

export const CurveId = {
  secp224r1: ((NEST_VENDOR << 16) | 0x0025) >>> 0,
  prime256v1: ((NEST_VENDOR << 16) | 0x001b) >>> 0,
} as const;

export const ServiceDirectoryMsg = { ServiceEndpointQuery: 0x00, ServiceEndpointResponse: 0x01 } as const;

/** Service endpoint node ids (NSR wyse_owner_service_v2.cpp; Nest's well-known service endpoint ids). */
export const ServiceEndpoint = {
  Directory: 0x18b4300200000001n,
  SoftwareUpdate: 0x18b4300200000002n,
  Wdm: 0x18b4300200000003n,
  LogUpload: 0x18b4300200000004n,
  TimeSync: 0x18b4300200000005n,
  Pairing: 0x18b4300200000010n,
  Tunnel: 0x18b4300200000011n,
  Router: 0x18b4300200000012n,
} as const;

export const WEAVE_PORT = 11095;

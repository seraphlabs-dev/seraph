import {
  createHash,
  createPublicKey,
  verify,
  type KeyObject,
} from "node:crypto";

export type DomainTag =
  | "seraph:v1:evidence"
  | "seraph:v1:field-commit"
  | "seraph:v1:merkle-leaf"
  | "seraph:v1:merkle-node";

export type SignatureAlgorithm = "ES256" | "Ed25519";

export interface MerkleProofStep {
  readonly position: "left" | "right";
  readonly hash: string;
}

export interface MerkleInclusionProof {
  readonly schemaVersion: "seraph.merkle-proof/v1";
  readonly leafHash: string;
  readonly leafIndex: number;
  readonly treeSize: number;
  readonly root: string;
  readonly steps: readonly MerkleProofStep[];
}

export interface EvidenceClaims {
  readonly tenantCommitment: string;
  readonly runId: string;
  readonly policyCommitment: string;
  readonly modelCommitment: string;
  readonly redactionCommitment: string;
  readonly evidenceDigest: string;
  readonly signerId: string;
  readonly keyId: string;
  readonly keyVersion: string;
  readonly authorizationRef: string;
  readonly issuedAt: string;
  readonly humanApprovalRef?: string;
}

export type TrustProfile =
  "local-undeployed-dev" | "testnet-dev" | "finalized-network";

export interface KeyRegistryEntry {
  readonly keyId: string;
  readonly keyVersion: string;
  readonly algorithm: SignatureAlgorithm;
  readonly publicKeyPem: string;
  readonly validFrom: string;
  readonly revokedAt?: string;
  readonly revocationReason?: "superseded" | "compromised";
  readonly compromiseEffectiveAt?: string;
  readonly protectionLevel?: string;
}

export interface TrustedCheckpoint {
  readonly networkId: string;
  readonly trustProfile: TrustProfile;
  readonly contractAddress: string;
  readonly batchSequence: number;
  readonly merkleRoot: string;
  readonly anchoredAt: string;
  readonly finalizedAt: string;
  readonly blockHeight: number;
  readonly txId: string;
  readonly verifierKeyHash: string;
}

export interface AuditPacket {
  readonly schemaVersion: "seraph.audit-packet/v1";
  readonly batchId: string;
  readonly batchStatus: "finalized";
  readonly attestationId: string;
  readonly claims: EvidenceClaims;
  readonly signatureAlgorithm: SignatureAlgorithm;
  readonly signatureEncoding: "asn1-der" | "raw-64";
  readonly signatureBase64: string;
  readonly merkleProof: MerkleInclusionProof;
  readonly anchor: TrustedCheckpoint;
}

export interface VerificationTrustInputs {
  readonly keyRegistry: readonly KeyRegistryEntry[];
  readonly trustedCheckpoint: TrustedCheckpoint;
  readonly allowLocalDevTrust?: boolean;
}

export interface SignedEvidencePacket {
  readonly claims: EvidenceClaims;
  readonly signatureAlgorithm: SignatureAlgorithm;
  readonly signatureEncoding: "asn1-der" | "raw-64";
  readonly signatureBase64: string;
  readonly merkleProof: MerkleInclusionProof;
  readonly anchorFinalizedAt: string;
  readonly trustedCheckpointRoot: string;
}

export interface VerificationResult {
  readonly ok: boolean;
  readonly reasons: readonly string[];
}

const HEX_64_RE = /^[0-9a-f]{64}$/;
const BASE64_RE =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const ISO_UTC_RE =
  /^(\d{4}-\d{2}-\d{2})T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?Z$/;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function parseStrictIsoUtc(value: string): number {
  const match = ISO_UTC_RE.exec(value);
  if (!match?.[1]) return NaN;
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) return NaN;
  return new Date(parsed).toISOString().slice(0, 10) === match[1]
    ? parsed
    : NaN;
}

export function isValidAsn1DerEcdsaSignature(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 8 || bytes.byteLength > 72 || bytes[0] !== 0x30) {
    return false;
  }
  const seqLen = bytes[1];
  if (seqLen === undefined || seqLen + 2 !== bytes.byteLength) return false;
  let offset = 2;
  for (let i = 0; i < 2; i++) {
    if (bytes[offset] !== 0x02) return false;
    const intLen = bytes[offset + 1];
    if (
      intLen === undefined ||
      intLen === 0 ||
      intLen > 33 ||
      offset + 2 + intLen > bytes.byteLength
    ) {
      return false;
    }
    const first = bytes[offset + 2];
    const second = bytes[offset + 3];
    if (first === undefined || (first & 0x80) !== 0) return false;
    if (first === 0x00 && (intLen === 1 || ((second ?? 0) & 0x80) === 0)) {
      return false;
    }
    offset += 2 + intLen;
  }
  return offset === bytes.byteLength;
}

function assertHex32(value: string, label: string): void {
  if (!HEX_64_RE.test(value)) {
    throw new Error(`${label} must be 64 lowercase hex characters`);
  }
}

function assertNoLoneSurrogates(text: string): void {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new Error(
          "Canonical JSON does not permit lone UTF-16 surrogates",
        );
      }
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new Error("Canonical JSON does not permit lone UTF-16 surrogates");
    }
  }
}

function serializeCanonical(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "string") {
    assertNoLoneSurrogates(value);
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Canonical JSON does not permit NaN or Infinity");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items: string[] = [];
    for (let i = 0; i < value.length; i++) {
      if (!(i in value) || value[i] === undefined) {
        throw new Error(
          "Canonical JSON does not permit sparse or undefined array elements",
        );
      }
      items.push(serializeCanonical(value[i]));
    }
    return `[${items.join(",")}]`;
  }
  if (typeof value === "object") {
    const proto: unknown = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new Error("Canonical JSON permits only plain objects");
    }
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, entryValue]) => entryValue !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs = entries.map(([key, entryValue]) => {
      assertNoLoneSurrogates(key);
      return `${JSON.stringify(key)}:${serializeCanonical(entryValue)}`;
    });
    return `{${pairs.join(",")}}`;
  }
  throw new Error(`Unsupported value type in canonical JSON: ${typeof value}`);
}

export function canonicalizeJson(value: unknown): string {
  if (value === undefined) {
    throw new Error("Top-level canonical JSON value cannot be undefined");
  }
  return serializeCanonical(value);
}

export function domainHashHex(
  domain: DomainTag,
  payload: string | Uint8Array,
): string {
  const hash = createHash("sha256");
  hash.update(Buffer.from(domain, "utf8"));
  hash.update(Uint8Array.of(0));
  hash.update(
    typeof payload === "string" ? Buffer.from(payload, "utf8") : payload,
  );
  return hash.digest("hex");
}

export function hashMerkleLeaf(canonicalLeafPayload: string): string {
  return domainHashHex("seraph:v1:merkle-leaf", canonicalLeafPayload);
}

export function commitBlindedField(
  fieldName: string,
  value: unknown,
  saltHex: string,
): string {
  if (!fieldName.trim()) {
    throw new Error("fieldName must be a non-empty string");
  }
  assertHex32(saltHex, "saltHex");
  const canonical = canonicalizeJson({
    field: fieldName,
    salt: saltHex,
    value,
  });
  return domainHashHex("seraph:v1:field-commit", canonical);
}

export function hashMerkleNode(leftHex: string, rightHex: string): string {
  assertHex32(leftHex, "leftHex");
  assertHex32(rightHex, "rightHex");
  return domainHashHex(
    "seraph:v1:merkle-node",
    Buffer.concat([Buffer.from(leftHex, "hex"), Buffer.from(rightHex, "hex")]),
  );
}

export function evidenceSigningPayload(claims: EvidenceClaims): Buffer {
  return Buffer.from(`seraph:v1:evidence\0${canonicalizeJson(claims)}`, "utf8");
}

export function expectedStepPositions(
  leafIndex: number,
  treeSize: number,
): readonly ("left" | "right")[] {
  const positions: ("left" | "right")[] = [];
  let cursor = leafIndex;
  let levelSize = treeSize;
  while (levelSize > 1) {
    if (cursor % 2 === 1) {
      positions.push("left");
    } else if (cursor + 1 < levelSize) {
      positions.push("right");
    }
    cursor = Math.floor(cursor / 2);
    levelSize = Math.ceil(levelSize / 2);
  }
  return positions;
}

export function verifyInclusionProof(proof: MerkleInclusionProof): boolean {
  if (!isPlainRecord(proof)) return false;
  if (proof.schemaVersion !== "seraph.merkle-proof/v1") return false;
  if (
    typeof proof.leafHash !== "string" ||
    typeof proof.root !== "string" ||
    !HEX_64_RE.test(proof.leafHash) ||
    !HEX_64_RE.test(proof.root)
  ) {
    return false;
  }
  if (
    !Number.isSafeInteger(proof.treeSize) ||
    proof.treeSize <= 0 ||
    !Number.isSafeInteger(proof.leafIndex) ||
    proof.leafIndex < 0 ||
    proof.leafIndex >= proof.treeSize
  ) {
    return false;
  }
  if (!Array.isArray(proof.steps)) return false;
  const expected = expectedStepPositions(proof.leafIndex, proof.treeSize);
  if (proof.steps.length !== expected.length) return false;

  let computed = proof.leafHash;
  for (let i = 0; i < proof.steps.length; i++) {
    const step = proof.steps[i];
    const expectedPos = expected[i];
    if (
      !isPlainRecord(step) ||
      step.position !== expectedPos ||
      typeof step.hash !== "string" ||
      !HEX_64_RE.test(step.hash)
    ) {
      return false;
    }
    computed =
      step.position === "left"
        ? hashMerkleNode(step.hash, computed)
        : hashMerkleNode(computed, step.hash);
  }
  return computed === proof.root;
}

function checkCompromisedKeyLifecycle(
  entry: KeyRegistryEntry,
  anchorMs: number,
  reasons: string[],
): void {
  const compMs =
    typeof entry.compromiseEffectiveAt === "string"
      ? parseStrictIsoUtc(entry.compromiseEffectiveAt)
      : NaN;
  const revMs =
    typeof entry.revokedAt === "string"
      ? parseStrictIsoUtc(entry.revokedAt)
      : NaN;
  if (entry.compromiseEffectiveAt !== undefined && !Number.isFinite(compMs)) {
    reasons.push("invalid compromiseEffectiveAt timestamp");
    return;
  }
  if (entry.revokedAt !== undefined && !Number.isFinite(revMs)) {
    reasons.push("invalid revokedAt timestamp");
    return;
  }
  const candidates = [compMs, revMs].filter((ms) => Number.isFinite(ms));
  if (candidates.length === 0) {
    reasons.push("invalid compromiseEffectiveAt/revokedAt timestamp");
    return;
  }
  if (anchorMs >= Math.min(...candidates)) {
    reasons.push("signing key was compromised at or before anchor timestamp");
  }
}

function checkKeyLifecycle(
  entry: KeyRegistryEntry,
  anchorMs: number,
  reasons: string[],
): void {
  const validFromMs =
    typeof entry.validFrom === "string"
      ? parseStrictIsoUtc(entry.validFrom)
      : NaN;
  if (!Number.isFinite(validFromMs) || anchorMs < validFromMs) {
    reasons.push("signing key was not yet valid at anchor timestamp");
  }
  const hasRevocationField =
    entry.revokedAt !== undefined ||
    entry.revocationReason !== undefined ||
    entry.compromiseEffectiveAt !== undefined;
  if (!hasRevocationField) return;

  if (entry.revocationReason === "compromised") {
    checkCompromisedKeyLifecycle(entry, anchorMs, reasons);
    return;
  }
  if (entry.revocationReason !== "superseded") {
    reasons.push(
      "key revocation record missing explicit valid revocationReason",
    );
    return;
  }
  if (entry.compromiseEffectiveAt !== undefined) {
    reasons.push(
      "superseded key record must not specify compromiseEffectiveAt",
    );
    return;
  }
  const revokedMs =
    typeof entry.revokedAt === "string"
      ? parseStrictIsoUtc(entry.revokedAt)
      : NaN;
  if (!Number.isFinite(revokedMs)) {
    reasons.push("invalid revokedAt timestamp for superseded key");
    return;
  }
  if (anchorMs >= revokedMs) {
    reasons.push("signing key was already superseded at anchor time");
  }
}

function matchesAlgorithmKeyType(
  algorithm: SignatureAlgorithm,
  publicKey: KeyObject,
): boolean {
  if (algorithm === "ES256") {
    return (
      publicKey.asymmetricKeyType === "ec" &&
      publicKey.asymmetricKeyDetails?.namedCurve === "prime256v1"
    );
  }
  if (algorithm === "Ed25519") {
    return publicKey.asymmetricKeyType === "ed25519";
  }
  return false;
}

function verifyCryptographicSignature(
  packet: SignedEvidencePacket,
  entry: KeyRegistryEntry,
  canonicalClaims: string,
): boolean {
  if (entry.algorithm !== "ES256" && entry.algorithm !== "Ed25519") {
    return false;
  }
  if (packet.signatureAlgorithm !== entry.algorithm) return false;
  const expectedEncoding = entry.algorithm === "ES256" ? "asn1-der" : "raw-64";
  if (packet.signatureEncoding !== expectedEncoding) return false;
  if (
    typeof packet.signatureBase64 !== "string" ||
    !packet.signatureBase64 ||
    !BASE64_RE.test(packet.signatureBase64)
  ) {
    return false;
  }
  const sigBytes = Buffer.from(packet.signatureBase64, "base64");
  if (sigBytes.toString("base64") !== packet.signatureBase64) {
    return false;
  }
  if (entry.algorithm === "Ed25519" && sigBytes.byteLength !== 64) {
    return false;
  }
  if (entry.algorithm === "ES256" && !isValidAsn1DerEcdsaSignature(sigBytes)) {
    return false;
  }
  if (
    typeof entry.publicKeyPem !== "string" ||
    !entry.publicKeyPem.trim().startsWith("-----BEGIN PUBLIC KEY-----")
  ) {
    return false;
  }
  try {
    const publicKey = createPublicKey({
      key: entry.publicKeyPem,
      format: "pem",
      type: "spki",
    });
    if (!matchesAlgorithmKeyType(entry.algorithm, publicKey)) {
      return false;
    }
    const payload = Buffer.from(
      `seraph:v1:evidence\0${canonicalClaims}`,
      "utf8",
    );
    return entry.algorithm === "ES256"
      ? verify("sha256", payload, publicKey, sigBytes)
      : verify(null, payload, publicKey, sigBytes);
  } catch {
    return false;
  }
}

const REQUIRED_HEX_CLAIM_FIELDS = [
  "tenantCommitment",
  "policyCommitment",
  "modelCommitment",
  "redactionCommitment",
  "evidenceDigest",
] as const;

const REQUIRED_TEXT_CLAIM_FIELDS = [
  "runId",
  "signerId",
  "keyId",
  "keyVersion",
  "authorizationRef",
] as const;

function validateEvidenceClaimsFields(
  claims: unknown,
  reasons: string[],
): boolean {
  if (!isPlainRecord(claims)) {
    reasons.push("claims must be a JSON object");
    return false;
  }
  for (const field of REQUIRED_HEX_CLAIM_FIELDS) {
    const val = claims[field];
    if (typeof val !== "string" || !HEX_64_RE.test(val)) {
      reasons.push(`claims.${field} must be 64 lowercase hex characters`);
    }
  }
  for (const field of REQUIRED_TEXT_CLAIM_FIELDS) {
    const val = claims[field];
    if (typeof val !== "string" || !val.trim()) {
      reasons.push(`claims.${field} must be a non-empty string`);
    }
  }
  if (
    claims["humanApprovalRef"] !== undefined &&
    (typeof claims["humanApprovalRef"] !== "string" ||
      !claims["humanApprovalRef"].trim())
  ) {
    reasons.push("claims.humanApprovalRef must be a non-empty string");
  }
  const issuedAt = claims["issuedAt"];
  if (
    typeof issuedAt !== "string" ||
    !Number.isFinite(parseStrictIsoUtc(issuedAt))
  ) {
    reasons.push("invalid claims.issuedAt UTC ISO-8601 timestamp");
  }
  return true;
}

function checkRegistryAndSignature(params: {
  readonly packet: SignedEvidencePacket;
  readonly keyRegistry: readonly KeyRegistryEntry[];
  readonly canonicalClaims: string | null;
  readonly anchorMs: number;
  readonly allowLocalDevTrust?: boolean;
  readonly trustProfile?: TrustProfile;
  readonly reasons: string[];
}): void {
  const {
    packet,
    keyRegistry,
    canonicalClaims,
    anchorMs,
    allowLocalDevTrust,
    trustProfile,
    reasons,
  } = params;
  const keyId = isPlainRecord(packet.claims)
    ? packet.claims["keyId"]
    : undefined;
  const keyVersion = isPlainRecord(packet.claims)
    ? packet.claims["keyVersion"]
    : undefined;
  const matchingKeys = keyRegistry.filter(
    (item) =>
      isPlainRecord(item) &&
      typeof keyId === "string" &&
      typeof keyVersion === "string" &&
      item.keyId === keyId &&
      item.keyVersion === keyVersion,
  );
  if (matchingKeys.length === 0) {
    reasons.push("matching keyId/keyVersion not found in trusted key registry");
    return;
  }
  if (matchingKeys.length > 1) {
    reasons.push("duplicate keyId/keyVersion entries in trusted key registry");
    return;
  }
  const keyEntry = matchingKeys[0]!;
  const isNonProdDevProfile =
    trustProfile === "local-undeployed-dev" || trustProfile === "testnet-dev";
  if (
    keyEntry.protectionLevel === "LOCAL_DEV_SOFTWARE" &&
    (allowLocalDevTrust !== true || !isNonProdDevProfile)
  ) {
    reasons.push(
      "LOCAL_DEV_SOFTWARE signing key requires local-undeployed-dev or testnet-dev trustProfile and explicit allowLocalDevTrust=true",
    );
  }
  if (keyEntry.algorithm !== packet.signatureAlgorithm) {
    reasons.push("signatureAlgorithm does not match key registry algorithm");
  }
  if (Number.isFinite(anchorMs)) {
    checkKeyLifecycle(keyEntry, anchorMs, reasons);
  }
  if (
    canonicalClaims === null ||
    !verifyCryptographicSignature(packet, keyEntry, canonicalClaims)
  ) {
    reasons.push("cryptographic signature verification failed");
  }
}

function verifyMerkleProofSection(
  merkleProof: MerkleInclusionProof,
  canonicalClaims: string | null,
  trustedRoot: string,
  reasons: string[],
): void {
  if (!isPlainRecord(merkleProof)) {
    reasons.push("merkleProof must be a JSON object");
    return;
  }
  if (canonicalClaims !== null) {
    const expectedLeaf = hashMerkleLeaf(canonicalClaims);
    if (merkleProof.leafHash !== expectedLeaf) {
      reasons.push("merkleProof.leafHash does not match canonical claims");
    }
  }
  if (merkleProof.root !== trustedRoot) {
    reasons.push(
      "merkleProof.root does not match trusted finalized checkpoint",
    );
  }
  if (!verifyInclusionProof(merkleProof)) {
    reasons.push("merkle inclusion proof failed verification");
  }
}

export function verifySignedEvidencePacket(
  packet: SignedEvidencePacket,
  keyRegistry: readonly KeyRegistryEntry[],
  options?: {
    readonly allowLocalDevTrust?: boolean;
    readonly trustProfile?: TrustProfile;
  },
): VerificationResult {
  const reasons: string[] = [];
  if (!isPlainRecord(packet)) {
    return { ok: false, reasons: ["packet must be a JSON object"] };
  }
  if (!Array.isArray(keyRegistry)) {
    return { ok: false, reasons: ["keyRegistry must be an array"] };
  }
  const anchorMs =
    typeof packet.anchorFinalizedAt === "string"
      ? parseStrictIsoUtc(packet.anchorFinalizedAt)
      : NaN;
  if (!Number.isFinite(anchorMs)) {
    reasons.push("invalid anchorFinalizedAt UTC ISO-8601 timestamp");
  }
  const hasClaimsObj = validateEvidenceClaimsFields(packet.claims, reasons);

  let canonicalClaims: string | null = null;
  if (hasClaimsObj) {
    try {
      canonicalClaims = canonicalizeJson(packet.claims);
    } catch (error) {
      reasons.push(
        `claims canonicalization failed: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  checkRegistryAndSignature({
    packet,
    keyRegistry,
    canonicalClaims,
    anchorMs,
    ...(options?.allowLocalDevTrust !== undefined
      ? { allowLocalDevTrust: options.allowLocalDevTrust }
      : {}),
    ...(options?.trustProfile !== undefined
      ? { trustProfile: options.trustProfile }
      : {}),
    reasons,
  });

  verifyMerkleProofSection(
    packet.merkleProof,
    canonicalClaims,
    packet.trustedCheckpointRoot,
    reasons,
  );
  return { ok: reasons.length === 0, reasons };
}

function validateCheckpointTrustProfile(
  trusted: TrustedCheckpoint,
  allowLocalDevTrust: boolean,
  reasons: string[],
): void {
  const normalizedNetworkId =
    typeof trusted.networkId === "string"
      ? trusted.networkId.trim().toLowerCase()
      : "";
  if (trusted.trustProfile === "local-undeployed-dev") {
    if (!allowLocalDevTrust) {
      reasons.push(
        "local-undeployed-dev trust profile requires explicit allowLocalDevTrust=true",
      );
    }
    return;
  }
  if (trusted.trustProfile === "testnet-dev") {
    if (!allowLocalDevTrust) {
      reasons.push(
        "testnet-dev trust profile requires explicit allowLocalDevTrust=true",
      );
    }
    if (normalizedNetworkId === "mainnet") {
      reasons.push("testnet-dev trust profile is forbidden on mainnet");
    } else if (normalizedNetworkId === "undeployed") {
      reasons.push(
        "testnet-dev trust profile cannot be used for undeployed; use local-undeployed-dev",
      );
    }
    return;
  }
  if (trusted.trustProfile !== "finalized-network") {
    const profileDesc =
      typeof trusted.trustProfile === "string"
        ? `"${trusted.trustProfile}"`
        : "non-string value";
    reasons.push(`unsupported trustedCheckpoint.trustProfile: ${profileDesc}`);
  }
}

function validateTrustedCheckpoint(
  trusted: TrustedCheckpoint,
  allowLocalDevTrust: boolean,
  reasons: string[],
): void {
  validateCheckpointTrustProfile(trusted, allowLocalDevTrust, reasons);
  if (typeof trusted.networkId !== "string" || !trusted.networkId.trim()) {
    reasons.push("trustedCheckpoint.networkId must be a non-empty string");
  }
  if (
    typeof trusted.contractAddress !== "string" ||
    !trusted.contractAddress.trim()
  ) {
    reasons.push(
      "trustedCheckpoint.contractAddress must be a non-empty string",
    );
  }
  if (typeof trusted.txId !== "string" || !trusted.txId.trim()) {
    reasons.push("trustedCheckpoint.txId must be a non-empty string");
  }
  if (
    !Number.isSafeInteger(trusted.batchSequence) ||
    trusted.batchSequence < 1
  ) {
    reasons.push(
      "trustedCheckpoint.batchSequence must be a positive safe integer",
    );
  }
  if (!Number.isSafeInteger(trusted.blockHeight) || trusted.blockHeight < 0) {
    reasons.push(
      "trustedCheckpoint.blockHeight must be a non-negative safe integer",
    );
  }
  if (
    typeof trusted.merkleRoot !== "string" ||
    !HEX_64_RE.test(trusted.merkleRoot)
  ) {
    reasons.push("trustedCheckpoint.merkleRoot must be 64 lowercase hex chars");
  }
  if (
    typeof trusted.verifierKeyHash !== "string" ||
    !HEX_64_RE.test(trusted.verifierKeyHash)
  ) {
    reasons.push(
      "trustedCheckpoint.verifierKeyHash must be 64 lowercase hex chars",
    );
  }
  const anchoredMs =
    typeof trusted.anchoredAt === "string"
      ? parseStrictIsoUtc(trusted.anchoredAt)
      : NaN;
  const finalizedMs =
    typeof trusted.finalizedAt === "string"
      ? parseStrictIsoUtc(trusted.finalizedAt)
      : NaN;
  if (!Number.isFinite(anchoredMs)) {
    reasons.push("invalid trustedCheckpoint.anchoredAt UTC ISO-8601 timestamp");
  }
  if (
    Number.isFinite(anchoredMs) &&
    Number.isFinite(finalizedMs) &&
    anchoredMs > finalizedMs
  ) {
    reasons.push("trustedCheckpoint.anchoredAt cannot exceed finalizedAt");
  }
}

function checkTrustedCheckpointBinding(
  packetAnchor: TrustedCheckpoint,
  trusted: TrustedCheckpoint,
  reasons: string[],
): void {
  const bindings: readonly [string, unknown, unknown][] = [
    ["networkId", packetAnchor.networkId, trusted.networkId],
    ["trustProfile", packetAnchor.trustProfile, trusted.trustProfile],
    ["contractAddress", packetAnchor.contractAddress, trusted.contractAddress],
    ["batchSequence", packetAnchor.batchSequence, trusted.batchSequence],
    ["merkleRoot", packetAnchor.merkleRoot, trusted.merkleRoot],
    ["anchoredAt", packetAnchor.anchoredAt, trusted.anchoredAt],
    ["finalizedAt", packetAnchor.finalizedAt, trusted.finalizedAt],
    ["blockHeight", packetAnchor.blockHeight, trusted.blockHeight],
    ["txId", packetAnchor.txId, trusted.txId],
    ["verifierKeyHash", packetAnchor.verifierKeyHash, trusted.verifierKeyHash],
  ];
  for (const [field, actual, expected] of bindings) {
    if (actual !== expected) {
      reasons.push(`anchor.${field} does not match trusted checkpoint`);
    }
  }
}

/**
 * Verifies a finalized `seraph.audit-packet/v1` against independently supplied
 * key-registry and finalized-checkpoint trust inputs. A packet can never
 * authenticate itself by supplying its own root, key registry, or finality.
 */
export function verifyAuditPacket(
  packet: AuditPacket,
  trustInputs: VerificationTrustInputs,
): VerificationResult {
  const reasons: string[] = [];
  if (!isPlainRecord(packet)) {
    return { ok: false, reasons: ["packet must be a JSON object"] };
  }
  if (
    !isPlainRecord(trustInputs) ||
    !isPlainRecord(trustInputs.trustedCheckpoint)
  ) {
    return { ok: false, reasons: ["trustedCheckpoint must be a JSON object"] };
  }
  if (!Array.isArray(trustInputs.keyRegistry)) {
    return { ok: false, reasons: ["keyRegistry must be an array"] };
  }
  if (packet.schemaVersion !== "seraph.audit-packet/v1") {
    reasons.push("unsupported audit packet schemaVersion");
  }
  if (packet.batchStatus !== "finalized") {
    reasons.push("audit packet batchStatus must be finalized");
  }
  if (typeof packet.batchId !== "string" || !packet.batchId.trim()) {
    reasons.push("audit packet batchId must be a non-empty string");
  }
  if (
    typeof packet.attestationId !== "string" ||
    !packet.attestationId.trim()
  ) {
    reasons.push("audit packet attestationId must be a non-empty string");
  }

  const trusted = trustInputs.trustedCheckpoint;
  const allowLocalDev = trustInputs.allowLocalDevTrust === true;
  validateTrustedCheckpoint(trusted, allowLocalDev, reasons);
  if (!isPlainRecord(packet.anchor)) {
    reasons.push("audit packet anchor must be a JSON object");
  } else {
    checkTrustedCheckpointBinding(packet.anchor, trusted, reasons);
  }

  const inner = verifySignedEvidencePacket(
    {
      claims: packet.claims,
      signatureAlgorithm: packet.signatureAlgorithm,
      signatureEncoding: packet.signatureEncoding,
      signatureBase64: packet.signatureBase64,
      merkleProof: packet.merkleProof,
      anchorFinalizedAt: trusted.finalizedAt,
      trustedCheckpointRoot: trusted.merkleRoot,
    },
    trustInputs.keyRegistry,
    {
      allowLocalDevTrust: allowLocalDev,
      trustProfile: trusted.trustProfile,
    },
  );
  reasons.push(...inner.reasons);
  return { ok: reasons.length === 0, reasons };
}

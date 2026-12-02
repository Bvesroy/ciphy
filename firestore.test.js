const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ALICE_UID = "alice_uid_001";
const BOB_UID = "bob_uid_002";
const CAROL_UID = "carol_uid_003";

const [emulatorHost, emulatorPortStr] = (
  process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085"
).split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

const SAMPLE_KEY_B64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const SAMPLE_SIG_B64 =
  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
const SAMPLE_FINGERPRINT = "A1B2-C3D4-E5F6-0718-9A0B-1C2D-3E4F-5061";
const SAMPLE_HASH_B64 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=";

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

// --- 1. Public Identity Directory ---
test("identities: unauthenticated denied; owner CRUD succeeds; non-owner get succeeds; cross-user write denied", async () => {
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const past = new Date(Date.now() - 5000);

  const validIdentity = {
    userId: ALICE_UID,
    displayHandle: "alice.relay",
    publicEncKeyB64: SAMPLE_KEY_B64,
    publicSignKeyB64: SAMPLE_KEY_B64,
    fingerprint: SAMPLE_FINGERPRINT,
    activeDeviceId: "dev_alice_01",
    keyVersion: 1,
    createdAt: past,
    updatedAt: past,
  };

  await assertFails(unauthDb.collection("identities").doc(ALICE_UID).set(validIdentity));
  await assertSucceeds(aliceDb.collection("identities").doc(ALICE_UID).set(validIdentity));

  // Bob can look up Alice's public keys by UID (zero PII)
  await assertSucceeds(bobDb.collection("identities").doc(ALICE_UID).get());
  // Bob cannot list all identities
  await assertFails(bobDb.collection("identities").get());
  // Bob cannot overwrite Alice's identity
  await assertFails(
    bobDb.collection("identities").doc(ALICE_UID).update({
      displayHandle: "hijacked",
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Alice can rotate keys (increment keyVersion)
  await assertSucceeds(
    aliceDb.collection("identities").doc(ALICE_UID).update({
      keyVersion: 2,
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Reject ghost field / shadow update
  await assertFails(
    aliceDb.collection("identities").doc(ALICE_UID).update({
      isAdmin: true,
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Reject future timestamp
  await assertFails(
    aliceDb.collection("identities").doc(ALICE_UID).update({
      displayHandle: "alice.future",
      updatedAt: new Date(Date.now() + 120000),
    })
  );
});

// --- 2. Enrolled Devices & Terminal Revocation ---
test("devices: owner enrollment, revocation terminal lock, cross-user isolation", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const past = new Date(Date.now() - 5000);

  const deviceRef = aliceDb.collection("users").doc(ALICE_UID).collection("devices").doc("dev_01");
  await assertSucceeds(
    deviceRef.set({
      userId: ALICE_UID,
      deviceName: "Pixel 9 Pro",
      publicEncKeyB64: SAMPLE_KEY_B64,
      publicSignKeyB64: SAMPLE_KEY_B64,
      fingerprint: SAMPLE_FINGERPRINT,
      hardwareBacked: true,
      status: "ACTIVE",
      createdAt: past,
      updatedAt: past,
    })
  );

  // Owner list succeeds
  await assertSucceeds(aliceDb.collection("users").doc(ALICE_UID).collection("devices").get());
  // Cross-user read/list denied
  await assertFails(bobDb.collection("users").doc(ALICE_UID).collection("devices").get());

  // Revoke device succeeds
  await assertSucceeds(
    deviceRef.update({
      status: "REVOKED",
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Terminal state lock: REVOKED device cannot be re-activated
  await assertFails(
    deviceRef.update({
      status: "ACTIVE",
      updatedAt: new Date(Date.now() - 500),
    })
  );
});

// --- 3. Recipient Profiles (PII Isolated) ---
test("recipients: owner-only CRUD, verified fingerprint updates, cross-user denied", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const past = new Date(Date.now() - 5000);

  const recRef = aliceDb.collection("users").doc(ALICE_UID).collection("recipients").doc("rec_bob");
  await assertSucceeds(
    recRef.set({
      userId: ALICE_UID,
      displayName: "Bob Legal",
      recipientUid: BOB_UID,
      publicEncKeyB64: SAMPLE_KEY_B64,
      publicSignKeyB64: SAMPLE_KEY_B64,
      verifiedFingerprint: SAMPLE_FINGERPRINT,
      trustStatus: "VERIFIED",
      preferredChannels: ["RELAY_VAULT", "TELEGRAM"],
      channelPolicy: "FALLBACK",
      channelTargetsJson: "{\"TELEGRAM\":\"123456\"}",
      groupName: "Legal",
      defaultRecipient: true,
      createdAt: past,
      updatedAt: past,
    })
  );

  await assertSucceeds(aliceDb.collection("users").doc(ALICE_UID).collection("recipients").get());
  await assertFails(bobDb.collection("users").doc(ALICE_UID).collection("recipients").doc("rec_bob").get());

  // Partial update allowed
  await assertSucceeds(
    recRef.update({
      trustStatus: "KEY_CHANGED",
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Reject redundant @DocumentId `id` field on create
  await assertFails(
    aliceDb.collection("users").doc(ALICE_UID).collection("recipients").doc("rec_bad").set({
      id: "rec_bad",
      userId: ALICE_UID,
      displayName: "Bad",
      publicEncKeyB64: SAMPLE_KEY_B64,
      publicSignKeyB64: SAMPLE_KEY_B64,
      verifiedFingerprint: SAMPLE_FINGERPRINT,
      trustStatus: "UNVERIFIED",
      preferredChannels: ["RELAY_VAULT"],
      channelPolicy: "PRIMARY",
      channelTargetsJson: "{}",
      defaultRecipient: false,
      createdAt: past,
      updatedAt: past,
    })
  );
});

// --- 4. Channel Configs & Security Config (Levels 1-10) ---
test("channelConfigs and securityConfig: owner CRUD and strict bounds", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const past = new Date(Date.now() - 5000);

  const chRef = aliceDb.collection("users").doc(ALICE_UID).collection("channelConfigs").doc("ch_s3");
  await assertSucceeds(
    chRef.set({
      userId: ALICE_UID,
      channelType: "S3_STORAGE",
      enabled: true,
      priority: 1,
      endpointUrl: "https://s3.us-east-1.amazonaws.com",
      bucketName: "cipher-vault-01",
      region: "us-east-1",
      createdAt: past,
      updatedAt: past,
    })
  );
  await assertFails(bobDb.collection("users").doc(ALICE_UID).collection("channelConfigs").get());

  const secRef = aliceDb.collection("users").doc(ALICE_UID).collection("securityConfig").doc("active");
  await assertSucceeds(
    secRef.set({
      userId: ALICE_UID,
      securityLevel: 6,
      stripExif: true,
      expiryHours: 24,
      singleUseToken: false,
      requireVerifiedKeys: true,
      requirePasscode: true,
      requireBiometric: true,
      ephemeralLocalCleanup: false,
      forbidInsecureFallback: false,
      contextPolicyEnabled: true,
      trustedWifiSsid: "Corp-5G",
      allowedRegion: "US",
      timeWindowStartHour: 8,
      timeWindowEndHour: 20,
      geofenceEnabled: false,
      geofenceLat: 37.7749,
      geofenceLng: -122.4194,
      geofenceRadiusMeters: 500,
      createdAt: past,
      updatedAt: past,
    })
  );

  // Reject out-of-range security level (11)
  await assertFails(
    secRef.update({
      securityLevel: 11,
      updatedAt: new Date(Date.now() - 1000),
    })
  );
});

// --- 5. Zero-Knowledge Encrypted Relay Packages ---
test("packages: sender create & status update, recipient query & consume increment, non-recipient denied", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const carolDb = testEnv.authenticatedContext(CAROL_UID).firestore();
  const past = new Date(Date.now() - 5000);

  const pkgRef = aliceDb.collection("packages").doc("pkg_001");
  await assertSucceeds(
    pkgRef.set({
      senderId: ALICE_UID,
      recipientUids: [ALICE_UID, BOB_UID],
      objectId: "obj_9f8e7d6c5b4a",
      captureType: "PHOTO",
      securityLevel: 5,
      cipherSuite: "XCHACHA20_POLY1305_SECRETSTREAM",
      ciphertextHashB64: SAMPLE_HASH_B64,
      ciphertextSizeBytes: 2048,
      storageMode: "FIRESTORE_INLINE",
      ciphertextInlineB64: "ZW5jcnlwdGVkX2RhdGE=",
      manifestJson: "{\"protocolVersion\":1,\"objectId\":\"obj_9f8e7d6c5b4a\"}",
      signatureB64: SAMPLE_SIG_B64,
      envelopesJson: "[{\"recipientId\":\"bob_uid_002\",\"wrappedDekB64\":\"abc\"}]",
      passcodeRequired: true,
      deliveryStatus: "STORED",
      deliveredChannels: ["RELAY_VAULT"],
      expiresAtMs: Date.now() + 3600000,
      singleUse: true,
      consumedCount: 0,
      createdAt: past,
      updatedAt: past,
    })
  );

  // Sender filtered query succeeds
  await assertSucceeds(aliceDb.collection("packages").where("senderId", "==", ALICE_UID).get());
  // Authorized recipient filtered query succeeds
  await assertSucceeds(
    bobDb.collection("packages").where("recipientUids", "array-contains", BOB_UID).get()
  );
  // Unfiltered query denied
  await assertFails(aliceDb.collection("packages").get());
  // Unauthorized Carol cannot read or query Alice/Bob package
  await assertFails(carolDb.collection("packages").doc("pkg_001").get());

  // Sender updates deliveryStatus
  await assertSucceeds(
    pkgRef.update({
      deliveryStatus: "DELIVERED",
      deliveredChannels: ["RELAY_VAULT", "TELEGRAM"],
      updatedAt: new Date(Date.now() - 2000),
    })
  );

  // Authorized recipient Bob increments consumedCount by 1
  await assertSucceeds(
    bobDb.collection("packages").doc("pkg_001").update({
      consumedCount: 1,
      updatedAt: new Date(Date.now() - 1500),
    })
  );

  // Recipient Bob cannot tamper with manifestJson or deliveryStatus
  await assertFails(
    bobDb.collection("packages").doc("pkg_001").update({
      manifestJson: "{\"tampered\":true}",
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Sender revokes package -> terminal state lock
  await assertSucceeds(
    pkgRef.update({
      deliveryStatus: "REVOKED",
      updatedAt: new Date(Date.now() - 500),
    })
  );
  await assertFails(
    pkgRef.update({
      deliveryStatus: "DELIVERED",
      updatedAt: new Date(Date.now() - 200),
    })
  );
});

// --- 6. Pairing Verifier & Parallel Immutable Ciphertext Chunks ---
test("identities pairing verifier and packages chunks: authorized access succeeds; tampering and cross-user denied", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const carolDb = testEnv.authenticatedContext(CAROL_UID).firestore();
  const past = new Date(Date.now() - 5000);

  // Alice publishes identity with zero-knowledge Argon2id pairing verifier
  await assertSucceeds(
    aliceDb.collection("identities").doc(ALICE_UID).set({
      userId: ALICE_UID,
      displayHandle: "alice.relay",
      publicEncKeyB64: SAMPLE_KEY_B64,
      publicSignKeyB64: SAMPLE_KEY_B64,
      fingerprint: SAMPLE_FINGERPRINT,
      activeDeviceId: "dev_alice_01",
      keyVersion: 1,
      pairingSaltB64: "MTIzNDU2Nzg5MDEyMzQ1Ng==",
      pairingVerifierB64: SAMPLE_HASH_B64,
      createdAt: past,
      updatedAt: past,
    })
  );

  // Alice rotates pairing password verifier
  await assertSucceeds(
    aliceDb.collection("identities").doc(ALICE_UID).update({
      pairingSaltB64: "OTg3NjU0MzIxMDk4NzY1NA==",
      pairingVerifierB64: SAMPLE_KEY_B64,
      updatedAt: new Date(Date.now() - 1000),
    })
  );

  // Alice creates a chunked package & writes chunk 0
  const pkgId = "pkg_chunked_001";
  const chunkRef = aliceDb.collection("packages").doc(pkgId).collection("chunks").doc("c_000");
  await assertSucceeds(
    chunkRef.set({
      senderId: ALICE_UID,
      recipientUids: [ALICE_UID, BOB_UID],
      chunkIndex: 0,
      dataB64: "ZW5jcnlwdGVkX2NodW5rXzA=",
      createdAt: past,
    })
  );

  // Authorized recipient Bob can list chunks using matching recipientUids filter
  await assertSucceeds(
    bobDb
      .collection("packages")
      .doc(pkgId)
      .collection("chunks")
      .where("recipientUids", "array-contains", BOB_UID)
      .get()
  );

  // Unauthorized Carol cannot read or list chunks
  await assertFails(
    carolDb.collection("packages").doc(pkgId).collection("chunks").doc("c_000").get()
  );

  // Chunks are immutable (even sender cannot silently mutate an uploaded chunk)
  await assertFails(
    chunkRef.update({
      dataB64: "dGFtcGVyZWQ=",
    })
  );
});


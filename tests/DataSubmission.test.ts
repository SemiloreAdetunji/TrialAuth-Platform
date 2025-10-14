import { describe, it, expect, beforeEach } from "vitest";
import { bufferCV, uintCV } from "@stacks/transactions";

const ERR_NOT_AUTHORIZED = 100;
const ERR_INVALID_TRIAL_ID = 101;
const ERR_INVALID_PATIENT = 102;
const ERR_SIGNATURE_MISMATCH = 105;
const ERR_ALREADY_SUBMITTED = 106;
const ERR_TRIAL_NOT_ACTIVE = 107;
const ERR_ROLE_NOT_VERIFIED = 109;
const ERR_ORACLE_NOT_SET = 111;
const ERR_INVALID_HASH_LENGTH = 113;
const ERR_INVALID_SIG_LENGTH = 114;
const ERR_MAX_SUBMISSIONS_EXCEEDED = 115;
const ERR_INVALID_STATUS = 116;
const ERR_VERIFICATION_FAILED = 118;
const ERR_INVALID_NONCE = 119;

interface Submission {
  trialId: number;
  patient: string;
  dataHash: Uint8Array;
  timestamp: number;
  submitter: string;
  status: boolean;
  nonce: number;
}

interface Result<T> {
  ok: boolean;
  value: T;
}

class DataSubmissionMock {
  state: {
    nextSubmissionId: number;
    maxSubmissionsPerTrial: number;
    oraclePrincipal: string | null;
    submissionFee: number;
    submissions: Map<number, Submission>;
    submissionSignatures: Map<number, Uint8Array[]>;
    patientNonces: Map<string, number>;
    trialSubmissionCount: Map<number, number>;
  } = {
    nextSubmissionId: 0,
    maxSubmissionsPerTrial: 1000,
    oraclePrincipal: null,
    submissionFee: 100,
    submissions: new Map(),
    submissionSignatures: new Map(),
    patientNonces: new Map(),
    trialSubmissionCount: new Map(),
  };
  blockHeight: number = 0;
  caller: string = "ST1DOCTOR";
  stxTransfers: Array<{ amount: number; from: string; to: string | null }> = [];
  roles: Map<string, Set<string>> = new Map();
  activeTrials: Set<number> = new Set();

  constructor() {
    this.reset();
  }

  reset() {
    this.state = {
      nextSubmissionId: 0,
      maxSubmissionsPerTrial: 1000,
      oraclePrincipal: null,
      submissionFee: 100,
      submissions: new Map(),
      submissionSignatures: new Map(),
      patientNonces: new Map(),
      trialSubmissionCount: new Map(),
    };
    this.blockHeight = 0;
    this.caller = "ST1DOCTOR";
    this.stxTransfers = [];
    this.roles = new Map();
    this.activeTrials = new Set();
  }

  hasRole(principal: string, role: string): Result<boolean> {
    const userRoles = this.roles.get(principal) || new Set();
    return { ok: true, value: userRoles.has(role) };
  }

  isTrialActive(trialId: number): Result<boolean> {
    return { ok: true, value: this.activeTrials.has(trialId) };
  }

  verifySignature(hash: Uint8Array, sig: Uint8Array, pubkey: Uint8Array): boolean {
    return hash.length === 32 && sig.length === 65 && pubkey.length === 33;
  }

  setOraclePrincipal(oracle: string): Result<boolean | number> {
    if (this.caller !== "ST1DOCTOR") return { ok: false, value: ERR_NOT_AUTHORIZED };
    this.state.oraclePrincipal = oracle;
    return { ok: true, value: true };
  }

  setMaxSubmissionsPerTrial(newMax: number): Result<boolean | number> {
    if (this.caller !== "ST1DOCTOR") return { ok: false, value: ERR_NOT_AUTHORIZED };
    if (newMax <= 0) return { ok: false, value: ERR_NOT_AUTHORIZED };
    this.state.maxSubmissionsPerTrial = newMax;
    return { ok: true, value: true };
  }

  setSubmissionFee(newFee: number): Result<boolean | number> {
    if (this.caller !== "ST1DOCTOR") return { ok: false, value: ERR_NOT_AUTHORIZED };
    if (newFee < 0) return { ok: false, value: ERR_NOT_AUTHORIZED };
    this.state.submissionFee = newFee;
    return { ok: true, value: true };
  }

  submitOutcome(
    trialId: number,
    patient: string,
    dataHash: Uint8Array,
    patientSig: Uint8Array,
    doctorSig: Uint8Array,
    patientPubkey: Uint8Array,
    doctorPubkey: Uint8Array,
    nonce: number
  ): Result<number> {
    const trialCount = this.state.trialSubmissionCount.get(trialId) || 0;
    if (trialCount >= this.state.maxSubmissionsPerTrial) return { ok: false, value: ERR_MAX_SUBMISSIONS_EXCEEDED };
    if (trialId <= 0) return { ok: false, value: ERR_INVALID_TRIAL_ID };
    if (patient === this.caller) return { ok: false, value: ERR_INVALID_PATIENT };
    if (dataHash.length !== 32) return { ok: false, value: ERR_INVALID_HASH_LENGTH };
    if (patientSig.length !== 65) return { ok: false, value: ERR_INVALID_SIG_LENGTH };
    if (doctorSig.length !== 65) return { ok: false, value: ERR_INVALID_SIG_LENGTH };
    const currentNonce = this.state.patientNonces.get(patient) || 0;
    if (nonce <= currentNonce) return { ok: false, value: ERR_INVALID_NONCE };
    if (!this.verifySignature(dataHash, patientSig, patientPubkey)) return { ok: false, value: ERR_VERIFICATION_FAILED };
    if (!this.verifySignature(dataHash, doctorSig, doctorPubkey)) return { ok: false, value: ERR_VERIFICATION_FAILED };
    if (!this.hasRole(patient, "patient").value) return { ok: false, value: ERR_ROLE_NOT_VERIFIED };
    if (!this.hasRole(this.caller, "doctor").value) return { ok: false, value: ERR_ROLE_NOT_VERIFIED };
    if (!this.isTrialActive(trialId).value) return { ok: false, value: ERR_TRIAL_NOT_ACTIVE };
    if (!this.state.oraclePrincipal) return { ok: false, value: ERR_ORACLE_NOT_SET };

    this.stxTransfers.push({ amount: this.state.submissionFee, from: this.caller, to: this.state.oraclePrincipal });

    const id = this.state.nextSubmissionId;
    const submission: Submission = {
      trialId,
      patient,
      dataHash,
      timestamp: this.blockHeight,
      submitter: this.caller,
      status: true,
      nonce,
    };
    this.state.submissions.set(id, submission);
    this.state.submissionSignatures.set(id, [patientSig, doctorSig]);
    this.state.patientNonces.set(patient, nonce + 1);
    this.state.trialSubmissionCount.set(trialId, trialCount + 1);
    this.state.nextSubmissionId++;
    return { ok: true, value: id };
  }

  verifySubmission(submissionId: number, dataHash: Uint8Array): Result<boolean | number> {
    const submission = this.state.submissions.get(submissionId);
    if (!submission) return { ok: false, value: ERR_ALREADY_SUBMITTED };
    if (!submission.status) return { ok: false, value: ERR_INVALID_STATUS };
    if (submission.dataHash.length !== dataHash.length || !submission.dataHash.every((v, i) => v === dataHash[i])) {
      return { ok: false, value: ERR_SIGNATURE_MISMATCH };
    }
    return { ok: true, value: true };
  }

  getSubmissionCount(): Result<number> {
    return { ok: true, value: this.state.nextSubmissionId };
  }
}

describe("DataSubmission", () => {
  let contract: DataSubmissionMock;

  beforeEach(() => {
    contract = new DataSubmissionMock();
    contract.reset();
  });

  it("submits outcome successfully", () => {
    contract.setOraclePrincipal("ST2ORACLE");
    contract.roles.set("ST3PATIENT", new Set(["patient"]));
    contract.roles.set("ST1DOCTOR", new Set(["doctor"]));
    contract.activeTrials.add(1);
    const dataHash = new Uint8Array(32).fill(1);
    const patientSig = new Uint8Array(65).fill(2);
    const doctorSig = new Uint8Array(65).fill(3);
    const patientPubkey = new Uint8Array(33).fill(4);
    const doctorPubkey = new Uint8Array(33).fill(5);
    const result = contract.submitOutcome(
      1,
      "ST3PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      1
    );
    expect(result.ok).toBe(true);
    expect(result.value).toBe(0);
    expect(contract.stxTransfers).toEqual([{ amount: 100, from: "ST1DOCTOR", to: "ST2ORACLE" }]);
  });

  it("rejects invalid trial id", () => {
    contract.setOraclePrincipal("ST2ORACLE");
    const dataHash = new Uint8Array(32).fill(1);
    const patientSig = new Uint8Array(65).fill(2);
    const doctorSig = new Uint8Array(65).fill(3);
    const patientPubkey = new Uint8Array(33).fill(4);
    const doctorPubkey = new Uint8Array(33).fill(5);
    const result = contract.submitOutcome(
      0,
      "ST3PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_TRIAL_ID);
  });

  it("rejects submission if patient is caller", () => {
    contract.setOraclePrincipal("ST2ORACLE");
    contract.caller = "ST3PATIENT";
    const dataHash = new Uint8Array(32).fill(1);
    const patientSig = new Uint8Array(65).fill(2);
    const doctorSig = new Uint8Array(65).fill(3);
    const patientPubkey = new Uint8Array(33).fill(4);
    const doctorPubkey = new Uint8Array(33).fill(5);
    const result = contract.submitOutcome(
      1,
      "ST3PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_PATIENT);
  });

  it("rejects invalid data hash length", () => {
    contract.setOraclePrincipal("ST2ORACLE");
    const dataHash = new Uint8Array(31).fill(1);
    const patientSig = new Uint8Array(65).fill(2);
    const doctorSig = new Uint8Array(65).fill(3);
    const patientPubkey = new Uint8Array(33).fill(4);
    const doctorPubkey = new Uint8Array(33).fill(5);
    const result = contract.submitOutcome(
      1,
      "ST3PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_HASH_LENGTH);
  });

  it("rejects invalid signature length", () => {
    contract.setOraclePrincipal("ST2ORACLE");
    const dataHash = new Uint8Array(32).fill(1);
    const patientSig = new Uint8Array(64).fill(2);
    const doctorSig = new Uint8Array(65).fill(3);
    const patientPubkey = new Uint8Array(33).fill(4);
    const doctorPubkey = new Uint8Array(33).fill(5);
    const result = contract.submitOutcome(
      1,
      "ST3PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_SIG_LENGTH);
  });

  it("rejects used nonce", () => {
    contract.setOraclePrincipal("ST2ORACLE");
    contract.roles.set("ST3PATIENT", new Set(["patient"]));
    contract.roles.set("ST1DOCTOR", new Set(["doctor"]));
    contract.activeTrials.add(1);
    const dataHash = new Uint8Array(32).fill(1);
    const patientSig = new Uint8Array(65).fill(2);
    const doctorSig = new Uint8Array(65).fill(3);
    const patientPubkey = new Uint8Array(33).fill(4);
    const doctorPubkey = new Uint8Array(33).fill(5);
    contract.submitOutcome(
      1,
      "ST3PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      1
    );
    const result = contract.submitOutcome(
      1,
      "ST3PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_INVALID_NONCE);
  });

  it("rejects if signature verification fails", () => {
    contract.setOraclePrincipal("ST2ORACLE");
    contract.roles.set("ST3PATIENT", new Set(["patient"]));
    contract.roles.set("ST1DOCTOR", new Set(["doctor"]));
    contract.activeTrials.add(1);
    const dataHash = new Uint8Array(32).fill(1);
    const patientSig = new Uint8Array(65).fill(2);
    const doctorSig = new Uint8Array(65).fill(3);
    const patientPubkey = new Uint8Array(32).fill(4);
    const doctorPubkey = new Uint8Array(33).fill(5);
    const result = contract.submitOutcome(
      1,
      "ST3PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_VERIFICATION_FAILED);
  });

  it("rejects if patient role not verified", () => {
    contract.setOraclePrincipal("ST2ORACLE");
    contract.roles.set("ST1DOCTOR", new Set(["doctor"]));
    contract.activeTrials.add(1);
    const dataHash = new Uint8Array(32).fill(1);
    const patientSig = new Uint8Array(65).fill(2);
    const doctorSig = new Uint8Array(65).fill(3);
    const patientPubkey = new Uint8Array(33).fill(4);
    const doctorPubkey = new Uint8Array(33).fill(5);
    const result = contract.submitOutcome(
      1,
      "ST3PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_ROLE_NOT_VERIFIED);
  });

  it("rejects if doctor role not verified", () => {
    contract.setOraclePrincipal("ST2ORACLE");
    contract.roles.set("ST3PATIENT", new Set(["patient"]));
    contract.activeTrials.add(1);
    const dataHash = new Uint8Array(32).fill(1);
    const patientSig = new Uint8Array(65).fill(2);
    const doctorSig = new Uint8Array(65).fill(3);
    const patientPubkey = new Uint8Array(33).fill(4);
    const doctorPubkey = new Uint8Array(33).fill(5);
    const result = contract.submitOutcome(
      1,
      "ST3PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_ROLE_NOT_VERIFIED);
  });

  it("rejects if trial not active", () => {
    contract.setOraclePrincipal("ST2ORACLE");
    contract.roles.set("ST3PATIENT", new Set(["patient"]));
    contract.roles.set("ST1DOCTOR", new Set(["doctor"]));
    const dataHash = new Uint8Array(32).fill(1);
    const patientSig = new Uint8Array(65).fill(2);
    const doctorSig = new Uint8Array(65).fill(3);
    const patientPubkey = new Uint8Array(33).fill(4);
    const doctorPubkey = new Uint8Array(33).fill(5);
    const result = contract.submitOutcome(
      1,
      "ST3PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      1
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_TRIAL_NOT_ACTIVE);
  });

  it("verifies submission successfully", () => {
    contract.setOraclePrincipal("ST2ORACLE");
    contract.roles.set("ST3PATIENT", new Set(["patient"]));
    contract.roles.set("ST1DOCTOR", new Set(["doctor"]));
    contract.activeTrials.add(1);
    const dataHash = new Uint8Array(32).fill(1);
    const patientSig = new Uint8Array(65).fill(2);
    const doctorSig = new Uint8Array(65).fill(3);
    const patientPubkey = new Uint8Array(33).fill(4);
    const doctorPubkey = new Uint8Array(33).fill(5);
    contract.submitOutcome(
      1,
      "ST3PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      1
    );
    const result = contract.verifySubmission(0, dataHash);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
  });

  it("rejects verification for non-existent submission", () => {
    const dataHash = new Uint8Array(32).fill(1);
    const result = contract.verifySubmission(99, dataHash);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_ALREADY_SUBMITTED);
  });

  it("rejects verification on hash mismatch", () => {
    contract.setOraclePrincipal("ST2ORACLE");
    contract.roles.set("ST3PATIENT", new Set(["patient"]));
    contract.roles.set("ST1DOCTOR", new Set(["doctor"]));
    contract.activeTrials.add(1);
    const dataHash = new Uint8Array(32).fill(1);
    const mismatchHash = new Uint8Array(32).fill(9);
    const patientSig = new Uint8Array(65).fill(2);
    const doctorSig = new Uint8Array(65).fill(3);
    const patientPubkey = new Uint8Array(33).fill(4);
    const doctorPubkey = new Uint8Array(33).fill(5);
    contract.submitOutcome(
      1,
      "ST3PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      1
    );
    const result = contract.verifySubmission(0, mismatchHash);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_SIGNATURE_MISMATCH);
  });

  it("sets submission fee successfully", () => {
    const result = contract.setSubmissionFee(200);
    expect(result.ok).toBe(true);
    expect(result.value).toBe(true);
    expect(contract.state.submissionFee).toBe(200);
  });

  it("rejects set submission fee by unauthorized", () => {
    contract.caller = "ST4UNAUTH";
    const result = contract.setSubmissionFee(200);
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_NOT_AUTHORIZED);
  });

  it("gets submission count correctly", () => {
    contract.setOraclePrincipal("ST2ORACLE");
    contract.roles.set("ST3PATIENT", new Set(["patient"]));
    contract.roles.set("ST1DOCTOR", new Set(["doctor"]));
    contract.activeTrials.add(1);
    const dataHash = new Uint8Array(32).fill(1);
    const patientSig = new Uint8Array(65).fill(2);
    const doctorSig = new Uint8Array(65).fill(3);
    const patientPubkey = new Uint8Array(33).fill(4);
    const doctorPubkey = new Uint8Array(33).fill(5);
    contract.submitOutcome(
      1,
      "ST3PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      1
    );
    const result = contract.getSubmissionCount();
    expect(result.ok).toBe(true);
    expect(result.value).toBe(1);
  });

  it("rejects submission when max exceeded", () => {
    contract.setOraclePrincipal("ST2ORACLE");
    contract.roles.set("ST3PATIENT", new Set(["patient"]));
    contract.roles.set("ST1DOCTOR", new Set(["doctor"]));
    contract.activeTrials.add(1);
    contract.state.maxSubmissionsPerTrial = 1;
    const dataHash = new Uint8Array(32).fill(1);
    const patientSig = new Uint8Array(65).fill(2);
    const doctorSig = new Uint8Array(65).fill(3);
    const patientPubkey = new Uint8Array(33).fill(4);
    const doctorPubkey = new Uint8Array(33).fill(5);
    contract.submitOutcome(
      1,
      "ST3PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      1
    );
    const result = contract.submitOutcome(
      1,
      "ST4PATIENT",
      dataHash,
      patientSig,
      doctorSig,
      patientPubkey,
      doctorPubkey,
      2
    );
    expect(result.ok).toBe(false);
    expect(result.value).toBe(ERR_MAX_SUBMISSIONS_EXCEEDED);
  });
});
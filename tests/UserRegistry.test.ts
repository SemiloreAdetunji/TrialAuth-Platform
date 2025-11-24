import { describe, it, expect, beforeEach } from "vitest"

const ERR_UNAUTHORIZED = 100
const ERR_ALREADY_REGISTERED = 101
const ERR_NOT_REGISTERED = 102
const ERR_INVALID_ROLE = 103
const ERR_INVALID_PUBKEY = 104
const ERR_ROLE_LOCKED = 105
const ERR_INVALID_CREDENTIALS_HASH = 106
const ERR_REGULATOR_ONLY = 107
const ERR_USER_BLOCKED = 108

interface User {
  role: string
  pubkey: string
  "credentials-hash": string | null
  "registered-at": bigint
  "is-active": boolean
  "role-locked": boolean
  blocked: boolean
}

interface PendingRegistration {
  user: string
  role: string
  pubkey: string
  "credentials-hash": string | null
}

class UserRegistryMock {
  users: Map<string, User> = new Map()
  pubkeyMap: Map<string, string> = new Map()
  pending: Map<bigint, PendingRegistration> = new Map()
  nonce: bigint = 0n
  deployer: string
  blockHeight: bigint = 100n

  constructor(deployer: string) {
    this.deployer = deployer
  }

  callReadOnly(fn: string, args: any[] = []) {
    return this.call(fn, args, true)
  }

  callPublic(fn: string, args: any[], sender: string) {
    return this.call(fn, args, false, sender)
  }

  private call(fn: string, args: any[], readonly: boolean, sender?: string): any {
    const txSender = sender ?? this.deployer

    const user = this.users.get(txSender)

    switch (fn) {
      case "get-user":
        return this.users.get(args[0]) ?? null

      case "get-user-by-pubkey":
        return this.pubkeyMap.get(args[0]) ?? null

      case "has-role": {
        const u = this.users.get(args[0])
        if (!u) return false
        return u["is-active"] && !u.blocked && u.role === args[1]
      }

      case "is-admin":
        return txSender === this.deployer || this.call("has-role", [txSender, "admin"], true)

      case "is-regulator":
        return this.call("has-role", [txSender, "regulator"], true)

      case "register-user": {
        const [role, pubkey, credHash] = args as [string, string, string | null]
        if (typeof pubkey !== "string" || pubkey.length !== 44) return { ok: false, value: ERR_INVALID_PUBKEY }
        if (credHash !== null && credHash.length !== 44) return { ok: false, value: ERR_INVALID_CREDENTIALS_HASH }
        if (this.users.has(txSender)) return { ok: false, value: ERR_ALREADY_REGISTERED }
        if (this.pubkeyMap.has(pubkey)) return { ok: false, value: ERR_ALREADY_REGISTERED }
        if (!["patient", "doctor", "researcher", "regulator", "admin"].includes(role)) {
          return { ok: false, value: ERR_INVALID_ROLE }
        }

        const sensitiveRoles = ["doctor", "researcher", "regulator", "admin"]
        if (sensitiveRoles.includes(role)) {
          const n = this.nonce
          this.pending.set(n, { user: txSender, role, pubkey, "credentials-hash": credHash })
          this.nonce += 1n
          return { ok: true, value: n }
        }

        // direct registration (patient + potentially others)
        this.users.set(txSender, {
          role,
          pubkey,
          "credentials-hash": credHash,
          "registered-at": this.blockHeight,
          "is-active": true,
          "role-locked": false,
          blocked: false,
        })
        this.pubkeyMap.set(pubkey, txSender)
        return { ok: true, value: true }
      }

      case "approve-registration": {
        if (!this.call("is-regulator", [txSender], true) && !this.call("is-admin", [txSender], true)) {
          return { ok: false, value: ERR_REGULATOR_ONLY }
        }
        const pending = this.pending.get(args[0] as bigint)
        if (!pending) return { ok: false, value: ERR_NOT_REGISTERED }

        this.users.set(pending.user, {
          role: pending.role,
          pubkey: pending.pubkey,
          "credentials-hash": pending["credentials-hash"],
          "registered-at": this.blockHeight,
          "is-active": true,
          "role-locked": true,
          blocked: false,
        })
        this.pubkeyMap.set(pending.pubkey, pending.user)
        this.pending.delete(args[0] as bigint)
        return { ok: true, value: true }
      }

      case "update-pubkey": {
        const userData = this.users.get(txSender)
        if (!userData) return { ok: false, value: ERR_NOT_REGISTERED }
        if (userData["role-locked"]) return { ok: false, value: ERR_ROLE_LOCKED }
        const newPubkey = args[0] as string
        if (typeof newPubkey !== "string" || newPubkey.length !== 44) return { ok: false, value: ERR_INVALID_PUBKEY }
        if (this.pubkeyMap.has(newPubkey)) return { ok: false, value: ERR_ALREADY_REGISTERED }

        this.pubkeyMap.delete(userData.pubkey)
        userData.pubkey = newPubkey
        this.pubkeyMap.set(newPubkey, txSender)
        return { ok: true, value: true }
      }

      case "block-user":
      case "unblock-user":
      case "emergency-deactivate": {
        if (!this.call("is-admin", [txSender], true)) return { ok: false, value: ERR_UNAUTHORIZED }
        const target = this.users.get(args[0])
        if (!target) return { ok: false, value: ERR_NOT_REGISTERED }
        if (fn === "block-user") {
          target.blocked = true
          target["is-active"] = false
        } else if (fn === "unblock-user") {
          target.blocked = false
          target["is-active"] = true
        } else {
          target["is-active"] = false
        }
        return { ok: true, value: true }
      }
    }
    return null
  }
}

describe("UserRegistry.clar - Core Identity & Authorization", () => {
  let sim: UserRegistryMock
  const deployer = "ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM"
  const patient = "ST2N7Y8A4V9B2Q3T1W8X9C5M6Q2J4R7T9P1K3H5N8"
  const doctor = "ST3J7X9K2M5N1P8Q4T6W2Y9C3V7B5N1M4Q8R2T6Y9"
  const regulator = "ST1X9C3V7B5N1M4Q8R2T6Y9K2M5N1P8Q4T6W2Y9C3V"

  beforeEach(() => {
    sim = new UserRegistryMock(deployer)
  })

  it("deploys and owner is admin", () => {
    expect(sim.callReadOnly("is-admin", [deployer])).toBe(true)
  })

  it("allows patient self-registration", () => {
    const pubkey = "A".repeat(44)
    const result = sim.callPublic("register-user", ["patient", pubkey, null], patient)
    expect(result).toEqual({ ok: true, value: true })

    const user = sim.callReadOnly("get-user", [patient]) as User
    expect(user.role).toBe("patient")
    expect(user["is-active"]).toBe(true)
    expect(user["role-locked"]).toBe(false)
  })

  it("requires regulator approval for doctor", () => {
    // Bootstrap first regulator using deployer (admin)
    const regRes = sim.callPublic("register-user", ["regulator", "R".repeat(44), null], regulator)
    expect(regRes.ok).toBe(true)
    const regNonce = regRes.value as bigint
    sim.callPublic("approve-registration", [regNonce], deployer)

    // Now register doctor (requires credentials hash)
    const pubkey = "B".repeat(44)
    const credHash = "C".repeat(43) + "="
    const pendingRes = sim.callPublic("register-user", ["doctor", pubkey, credHash], doctor)
    expect(pendingRes.ok).toBe(true)
    const nonce = pendingRes.value as bigint

    expect(sim.callReadOnly("get-user", [doctor])).toBeNull()

    sim.callPublic("approve-registration", [nonce], regulator)

    const user = sim.callReadOnly("get-user", [doctor]) as User
    expect(user.role).toBe("doctor")
    expect(user["role-locked"]).toBe(true)
    expect(user["is-active"]).toBe(true)
  })

  it("prevents duplicate pubkey registration", () => {
    const pubkey = "D".repeat(44)
    sim.callPublic("register-user", ["patient", pubkey, null], patient)
    const second = sim.callPublic("register-user", ["patient", pubkey, null], doctor)
    expect(second).toEqual({ ok: false, value: ERR_ALREADY_REGISTERED })
  })

  it("allows pubkey update only if role not locked", () => {
    // Patient (not locked)
    const oldKey = "E".repeat(44)
    const newKey = "F".repeat(44)
    sim.callPublic("register-user", ["patient", oldKey, null], patient)
    const update = sim.callPublic("update-pubkey", [newKey], patient)
    expect(update).toEqual({ ok: true, value: true })

    // Bootstrap regulator
    const regRes = sim.callPublic("register-user", ["regulator", "R".repeat(44), null], regulator)
    sim.callPublic("approve-registration", [regRes.value as bigint], deployer)

    // Doctor (role-locked after approval)
    const doctorKey = "G".repeat(44)
    const docRes = sim.callPublic("register-user", ["doctor", doctorKey, null], doctor)
    sim.callPublic("approve-registration", [docRes.value as bigint], regulator)

    const lockedUpdate = sim.callPublic("update-pubkey", ["H".repeat(44)], doctor)
    expect(lockedUpdate).toEqual({ ok: false, value: ERR_ROLE_LOCKED })
  })

  it("admin can block and unblock users", () => {
    sim.callPublic("register-user", ["patient", "I".repeat(44), null], patient)

    sim.callPublic("block-user", [patient], deployer)
    expect(sim.callReadOnly("has-role", [patient, "patient"])).toBe(false)

    sim.callPublic("unblock-user", [patient], deployer)
    expect(sim.callReadOnly("has-role", [patient, "patient"])).toBe(true)
  })
  
  it("prevents registration with invalid role", () => {
    const res = sim.callPublic("register-user", ["hacker", "J".repeat(44), null], patient)
    expect(res).toEqual({ ok: false, value: ERR_INVALID_ROLE })
  })
})
(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-UNAUTHORIZED u100)
(define-constant ERR-ALREADY-REGISTERED u101)
(define-constant ERR-NOT-REGISTERED u102)
(define-constant ERR-INVALID-ROLE u103)
(define-constant ERR-INVALID-PUBKEY u104)
(define-constant ERR-ROLE-LOCKED u105)
(define-constant ERR-INVALID-CREDENTIALS-HASH u106)
(define-constant ERR-REGULATOR-ONLY u107)
(define-constant ERR-USER-BLOCKED u108)

(define-constant ROLE-PATIENT "patient")
(define-constant ROLE-DOCTOR "doctor")
(define-constant ROLE-RESEARCHER "researcher")
(define-constant ROLE-REGULATOR "regulator")
(define-constant ROLE-ADMIN "admin")

(define-data-var nonce-nonce uint u0)

(define-map users
  principal
  {
    role: (string-ascii 32),
    pubkey: (buff 33),
    credentials-hash: (optional (buff 32)),
    registered-at: uint,
    is-active: bool,
    role-locked: bool,
    blocked: bool
  }
)

(define-map pubkey-to-principal
  (buff 33)
  principal
)

(define-map pending-registrations
  uint
  {
    user: principal,
    role: (string-ascii 32),
    pubkey: (buff 33),
    credentials-hash: (optional (buff 32))
  }
)

(define-read-only (is-valid-role (role (string-ascii 32)))
  (or
    (is-eq role ROLE-PATIENT)
    (is-eq role ROLE-DOCTOR)
    (is-eq role ROLE-RESEARCHER)
    (is-eq role ROLE-REGULATOR)
    (is-eq role ROLE-ADMIN)
  )
)

(define-read-only (get-user (user principal))
  (map-get? users user)
)

(define-read-only (get-user-by-pubkey (pubkey (buff 33)))
  (map-get? pubkey-to-principal pubkey)
)

(define-read-only (has-role (user principal) (role (string-ascii 32)))
  (match (map-get? users user)
    user-data (and
      (get is-active user-data)
      (not (get blocked user-data))
      (is-eq (get role user-data) role))
    false
  )
)

(define-read-only (is-regulator (user principal))
  (has-role user ROLE-REGULATOR)
)

(define-read-only (is-admin (user principal))
  (has-role user ROLE-ADMIN)
)

(define-private (assert-authorized-admin)
  (asserts! (or (is-eq tx-sender CONTRACT-OWNER) (is-admin tx-sender)) (err ERR-UNAUTHORIZED))
)

(define-private (assert-regulator)
  (asserts! (or (is-regulator tx-sender) (is-admin tx-sender)) (err ERR-REGULATOR-ONLY))
)

(define-public (register-user
    (role (string-ascii 32))
    (pubkey (buff 33))
    (credentials-hash (optional (buff 32))))
  (let (
        (existing-user (map-get? users tx-sender))
        (existing-principal (map-get? pubkey-to-principal pubkey))
      )
    (asserts! (is-none existing-user) (err ERR-ALREADY-REGISTERED))
    (asserts! (is-none existing-principal) (err ERR-ALREADY-REGISTERED))
    (asserts! (is-valid-role role) (err ERR-INVALID-ROLE))
    (asserts! (is-eq (len pubkey) u33) (err ERR-INVALID-PUBKEY))
    (if (is-some credentials-hash)
      (asserts! (is-eq (len (unwrap! credentials-hash (err ERR-INVALID-CREDENTIALS-HASH))) u32) (err ERR-INVALID-CREDENTIALS-HASH))
      true
    )
    (if (or (is-eq role ROLE-DOCTOR) (is-eq role ROLE-RESEARCHER) (is-eq role ROLE-REGULATOR))
      (let ((nonce (var-get nonce-nonce)))
        (map-set pending-registrations nonce
          {
            user: tx-sender,
            role: role,
            pubkey: pubkey,
            credentials-hash: credentials-hash
          }
        )
        (var-set nonce-nonce (+ nonce u1))
        (ok nonce)
      )
      (begin
        (map-set users tx-sender
          {
            role: role,
            pubkey: pubkey,
            credentials-hash: credentials-hash,
            registered-at: block-height,
            is-active: true,
            role-locked: false,
            blocked: false
          }
        )
        (map-set pubkey-to-principal pubkey tx-sender)
        (ok true)
      )
    )
  )
)

(define-public (approve-registration (nonce uint))
  (let (
        (pending (map-get? pending-registrations nonce))
      )
    (assert-regulator)
    (match pending
      reg
        (let ((user-principal (get user reg)))
          (asserts! (is-none (map-get? users user-principal)) (err ERR-ALREADY-REGISTERED))
          (map-set users user-principal
            {
              role: (get role reg),
              pubkey: (get pubkey reg),
              credentials-hash: (get credentials-hash reg),
              registered-at: block-height,
              is-active: true,
              role-locked: true,
              blocked: false
            }
          )
          (map-set pubkey-to-principal (get pubkey reg) user-principal)
          (map-delete pending-registrations nonce)
          (ok true)
        )
      (err ERR-NOT-REGISTERED)
    )
  )
)

(define-public (reject-registration (nonce uint))
  (let ((pending (map-get? pending-registrations nonce)))
    (assert-regulator)
    (asserts! (is-some pending) (err ERR-NOT-REGISTERED))
    (map-delete pending-registrations nonce)
    (ok true)
  )
)

(define-public (update-pubkey (new-pubkey (buff 33)))
  (let ((user-data (unwrap! (map-get? users tx-sender) (err ERR-NOT-REGISTERED))))
    (asserts! (not (get role-locked user-data)) (err ERR-ROLE-LOCKED))
    (asserts! (is-eq (len new-pubkey) u33) (err ERR-INVALID-PUBKEY))
    (asserts! (is-none (map-get? pubkey-to-principal new-pubkey)) (err ERR-ALREADY-REGISTERED))
    (map-delete pubkey-to-principal (get pubkey user-data))
    (map-set users tx-sender (merge user-data { pubkey: new-pubkey }))
    (map-set pubkey-to-principal new-pubkey tx-sender)
    (ok true)
  )
)

(define-public (block-user (user principal))
  (assert-authorized-admin)
  (match (map-get? users user)
    user-data
      (begin
        (map-set users user (merge user-data { blocked: true, is-active: false }))
        (ok true)
      )
    (err ERR-NOT-REGISTERED)
  )
)

(define-public (unblock-user (user principal))
  (assert-authorized-admin)
  (match (map-get? users user)
    user-data
      (begin
        (map-set users user (merge user-data { blocked: false, is-active: true }))
        (ok true)
      )
    (err ERR-NOT-REGISTERED)
  )
)

(define-public (emergency-deactivate (user principal))
  (assert-authorized-admin)
  (match (map-get? users user)
    user-data
      (begin
        (map-set users user (merge user-data { is-active: false }))
        (ok true)
      )
    (err ERR-NOT-REGISTERED)
  )
)

(define-read-only (get-pending-registration (nonce uint))
  (map-get? pending-registrations nonce)
)

(define-read-only (get-registration-nonce)
  (var-get nonce-nonce)
)
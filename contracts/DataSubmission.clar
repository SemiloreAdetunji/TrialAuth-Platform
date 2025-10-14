(define-constant ERR-NOT-AUTHORIZED u100)
(define-constant ERR-INVALID-TRIAL-ID u101)
(define-constant ERR-INVALID-PATIENT u102)
(define-constant ERR-INVALID-DATA-HASH u103)
(define-constant ERR-INVALID-SIGNATURE u104)
(define-constant ERR-SIGNATURE-MISMATCH u105)
(define-constant ERR-ALREADY-SUBMITTED u106)
(define-constant ERR-TRIAL-NOT-ACTIVE u107)
(define-constant ERR-INVALID-TIMESTAMP u108)
(define-constant ERR-ROLE-NOT-VERIFIED u109)
(define-constant ERR-INVALID-SIG-COUNT u110)
(define-constant ERR-ORACLE-NOT-SET u111)
(define-constant ERR-INVALID-ORACLE-DATA u112)
(define-constant ERR-INVALID-HASH-LENGTH u113)
(define-constant ERR-INVALID-SIG-LENGTH u114)
(define-constant ERR-MAX-SUBMISSIONS-EXCEEDED u115)
(define-constant ERR-INVALID-STATUS u116)
(define-constant ERR-INVALID-PUBKEY u117)
(define-constant ERR-VERIFICATION-FAILED u118)
(define-constant ERR-INVALID-NONCE u119)
(define-constant ERR-NONCE-USED u120)

(define-data-var next-submission-id uint u0)
(define-data-var max-submissions-per-trial uint u1000)
(define-data-var oracle-principal (optional principal) none)
(define-data-var submission-fee uint u100)

(define-map submissions
  uint
  {
    trial-id: uint,
    patient: principal,
    data-hash: (buff 32),
    timestamp: uint,
    submitter: principal,
    status: bool,
    nonce: uint
  }
)

(define-map submission-signatures
  uint
  (list 2 (buff 65))
)

(define-map patient-nonces
  principal
  uint
)

(define-map trial-submission-count
  uint
  uint
)

(define-read-only (get-submission (id uint))
  (map-get? submissions id)
)

(define-read-only (get-submission-signatures (id uint))
  (map-get? submission-signatures id)
)

(define-read-only (get-patient-nonce (patient principal))
  (default-to u0 (map-get? patient-nonces patient))
)

(define-read-only (get-trial-submission-count (trial-id uint))
  (default-to u0 (map-get? trial-submission-count trial-id))
)

(define-private (validate-trial-id (trial-id uint))
  (if (> trial-id u0)
    (ok true)
    (err ERR-INVALID-TRIAL-ID))
)

(define-private (validate-patient (patient principal))
  (if (not (is-eq patient tx-sender))
    (ok true)
    (err ERR-INVALID-PATIENT))
)

(define-private (validate-data-hash (hash (buff 32)))
  (if (is-eq (len hash) u32)
    (ok true)
    (err ERR-INVALID-HASH-LENGTH))
)

(define-private (validate-signature (sig (buff 65)))
  (if (is-eq (len sig) u65)
    (ok true)
    (err ERR-INVALID-SIG-LENGTH))
)

(define-private (validate-signatures (sigs (list 2 (buff 65))))
  (if (is-eq (len sigs) u2)
    (ok true)
    (err ERR-INVALID-SIG-COUNT))
)

(define-private (validate-timestamp (ts uint))
  (if (>= ts block-height)
    (ok true)
    (err ERR-INVALID-TIMESTAMP))
)

(define-private (validate-nonce (patient principal) (nonce uint))
  (let ((current-nonce (get-patient-nonce patient)))
    (if (> nonce current-nonce)
      (ok true)
      (err ERR-INVALID-NONCE)))
)

(define-private (verify-signature (hash (buff 32)) (sig (buff 65)) (pubkey (buff 33)))
  (secp256k1-verify hash sig pubkey)
)

(define-public (set-oracle-principal (oracle principal))
  (begin
    (asserts! (is-eq tx-sender contract-caller) (err ERR-NOT-AUTHORIZED))
    (var-set oracle-principal (some oracle))
    (ok true)
  )
)

(define-public (set-max-submissions-per-trial (new-max uint))
  (begin
    (asserts! (is-eq tx-sender contract-caller) (err ERR-NOT-AUTHORIZED))
    (asserts! (> new-max u0) (err ERR-INVALID-UPDATE-PARAM))
    (var-set max-submissions-per-trial new-max)
    (ok true)
  )
)

(define-public (set-submission-fee (new-fee uint))
  (begin
    (asserts! (is-eq tx-sender contract-caller) (err ERR-NOT-AUTHORIZED))
    (asserts! (>= new-fee u0) (err ERR-INVALID-UPDATE-PARAM))
    (var-set submission-fee new-fee)
    (ok true)
  )
)

(define-public (submit-outcome
  (trial-id uint)
  (patient principal)
  (data-hash (buff 32))
  (patient-sig (buff 65))
  (doctor-sig (buff 65))
  (patient-pubkey (buff 33))
  (doctor-pubkey (buff 33))
  (nonce uint)
)
  (let (
    (next-id (var-get next-submission-id))
    (trial-count (get-trial-submission-count trial-id))
    (oracle (unwrap! (var-get oracle-principal) (err ERR-ORACLE-NOT-SET)))
  )
    (asserts! (< trial-count (var-get max-submissions-per-trial)) (err ERR-MAX-SUBMISSIONS-EXCEEDED))
    (try! (validate-trial-id trial-id))
    (try! (validate-patient patient))
    (try! (validate-data-hash data-hash))
    (try! (validate-signature patient-sig))
    (try! (validate-signature doctor-sig))
    (try! (validate-nonce patient nonce))
    (asserts! (verify-signature data-hash patient-sig patient-pubkey) (err ERR-VERIFICATION-FAILED))
    (asserts! (verify-signature data-hash doctor-sig doctor-pubkey) (err ERR-VERIFICATION-FAILED))
    (try! (contract-call? .user-registry has-role patient "patient"))
    (try! (contract-call? .user-registry has-role tx-sender "doctor"))
    (try! (contract-call? .trial-registry is-trial-active trial-id))
    (try! (stx-transfer? (var-get submission-fee) tx-sender oracle))
    (map-set submissions next-id
      {
        trial-id: trial-id,
        patient: patient,
        data-hash: data-hash,
        timestamp: block-height,
        submitter: tx-sender,
        status: true,
        nonce: nonce
      }
    )
    (map-set submission-signatures next-id (list patient-sig doctor-sig))
    (map-set patient-nonces patient (+ nonce u1))
    (map-set trial-submission-count trial-id (+ trial-count u1))
    (var-set next-submission-id (+ next-id u1))
    (print { event: "outcome-submitted", id: next-id })
    (ok next-id)
  )
)

(define-public (verify-submission
  (submission-id uint)
  (data-hash (buff 32))
)
  (let ((submission (map-get? submissions submission-id)))
    (match submission
      s
        (begin
          (asserts! (is-eq (get data-hash s) data-hash) (err ERR-SIGNATURE-MISMATCH))
          (asserts! (get status s) (err ERR-INVALID-STATUS))
          (ok true)
        )
      (err ERR-ALREADY-SUBMITTED)
    )
  )
)

(define-public (get-submission-count)
  (ok (var-get next-submission-id))
)
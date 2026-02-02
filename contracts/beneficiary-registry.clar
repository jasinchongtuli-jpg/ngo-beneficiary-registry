;; NGO Beneficiary Registry Smart Contract
;; Manages verified beneficiaries for humanitarian aid distribution

;; Constants
(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_FOUND (err u101))
(define-constant ERR_ALREADY_EXISTS (err u102))
(define-constant ERR_INVALID_STATUS (err u103))
(define-constant ERR_NOT_VERIFIED (err u104))
(define-constant ERR_DISBURSEMENT_LIMIT_REACHED (err u105))
(define-constant ERR_COOLDOWN_ACTIVE (err u106))
(define-constant ERR_INVALID_AMOUNT (err u107))
(define-constant ERR_NGO_NOT_ACTIVE (err u108))
(define-constant ERR_ALREADY_VERIFIED (err u109))
(define-constant ERR_INVALID_ROLE (err u110))

;; Verification status codes
(define-constant STATUS_PENDING u0)
(define-constant STATUS_VERIFIED u1)
(define-constant STATUS_SUSPENDED u2)
(define-constant STATUS_REVOKED u3)

;; Role definitions
(define-constant ROLE_ADMIN u1)
(define-constant ROLE_VERIFIER u2)
(define-constant ROLE_DISTRIBUTOR u3)

;; Data Variables
(define-data-var ngo-counter uint u0)
(define-data-var beneficiary-counter uint u0)
(define-data-var disbursement-counter uint u0)

;; Data Maps

;; NGO Organizations
(define-map ngos
  { ngo-id: uint }
  {
    ngo-principal: principal,
    name: (string-ascii 100),
    is-active: bool,
    total-beneficiaries: uint,
    total-disbursements: uint,
    registration-height: uint
  }
)

;; NGO Staff with roles
(define-map ngo-staff
  { staff-principal: principal, ngo-id: uint }
  {
    role: uint,
    is-active: bool,
    assigned-height: uint
  }
)

;; Principal to NGO mapping
(define-map principal-to-ngo
  { principal-key: principal }
  { ngo-id: uint }
)

;; Beneficiary Records
(define-map beneficiaries
  { beneficiary-id: uint }
  {
    beneficiary-principal: principal,
    identity-hash: (buff 32),
    ngo-id: uint,
    verification-status: uint,
    registered-height: uint,
    verified-height: uint,
    verified-by: (optional principal),
    family-unit-id: (optional uint),
    total-received: uint,
    last-disbursement-height: uint,
    is-active: bool
  }
)

;; Principal to beneficiary mapping
(define-map principal-to-beneficiary
  { principal-key: principal }
  { beneficiary-id: uint }
)

;; Identity hash to beneficiary mapping (prevent duplicates)
(define-map identity-to-beneficiary
  { identity-hash: (buff 32) }
  { beneficiary-id: uint }
)

;; Disbursement records
(define-map disbursements
  { disbursement-id: uint }
  {
    beneficiary-id: uint,
    ngo-id: uint,
    program-id: (string-ascii 50),
    amount: uint,
    disbursed-by: principal,
    disbursement-height: uint,
    notes: (string-ascii 200)
  }
)

;; Program-specific tracking
(define-map program-claims
  { beneficiary-id: uint, program-id: (string-ascii 50) }
  {
    claim-count: uint,
    total-amount: uint,
    last-claim-height: uint
  }
)

;; Program configurations
(define-map programs
  { ngo-id: uint, program-id: (string-ascii 50) }
  {
    max-claims-per-beneficiary: uint,
    max-amount-per-claim: uint,
    cooldown-period: uint,
    is-active: bool
  }
)

;; Family units
(define-map family-units
  { family-unit-id: uint }
  {
    head-beneficiary-id: uint,
    member-count: uint,
    created-height: uint
  }
)

;; Read-only functions

(define-read-only (get-ngo (ngo-id uint))
  (map-get? ngos { ngo-id: ngo-id })
)

(define-read-only (get-beneficiary (beneficiary-id uint))
  (map-get? beneficiaries { beneficiary-id: beneficiary-id })
)

(define-read-only (get-beneficiary-by-principal (principal-key principal))
  (match (map-get? principal-to-beneficiary { principal-key: principal-key })
    mapping (map-get? beneficiaries { beneficiary-id: (get beneficiary-id mapping) })
    none
  )
)

(define-read-only (get-beneficiary-by-identity (identity-hash (buff 32)))
  (match (map-get? identity-to-beneficiary { identity-hash: identity-hash })
    mapping (map-get? beneficiaries { beneficiary-id: (get beneficiary-id mapping) })
    none
  )
)

(define-read-only (get-disbursement (disbursement-id uint))
  (map-get? disbursements { disbursement-id: disbursement-id })
)

(define-read-only (get-program-claims (beneficiary-id uint) (program-id (string-ascii 50)))
  (map-get? program-claims { beneficiary-id: beneficiary-id, program-id: program-id })
)

(define-read-only (get-program-config (ngo-id uint) (program-id (string-ascii 50)))
  (map-get? programs { ngo-id: ngo-id, program-id: program-id })
)

(define-read-only (get-staff-role (staff-principal principal) (ngo-id uint))
  (map-get? ngo-staff { staff-principal: staff-principal, ngo-id: ngo-id })
)

(define-read-only (get-ngo-by-principal (principal-key principal))
  (match (map-get? principal-to-ngo { principal-key: principal-key })
    mapping (map-get? ngos { ngo-id: (get ngo-id mapping) })
    none
  )
)

(define-read-only (get-family-unit (family-unit-id uint))
  (map-get? family-units { family-unit-id: family-unit-id })
)

(define-read-only (get-counters)
  {
    ngo-count: (var-get ngo-counter),
    beneficiary-count: (var-get beneficiary-counter),
    disbursement-count: (var-get disbursement-counter)
  }
)

;; Authorization checks

(define-private (is-contract-owner)
  (is-eq tx-sender CONTRACT_OWNER)
)

(define-private (has-role (staff-principal principal) (ngo-id uint) (required-role uint))
  (match (map-get? ngo-staff { staff-principal: staff-principal, ngo-id: ngo-id })
    staff-data (and (get is-active staff-data) (is-eq (get role staff-data) required-role))
    false
  )
)

(define-private (has-any-role (staff-principal principal) (ngo-id uint))
  (match (map-get? ngo-staff { staff-principal: staff-principal, ngo-id: ngo-id })
    staff-data (get is-active staff-data)
    false
  )
)

;; Public functions

;; Register a new NGO
(define-public (register-ngo (name (string-ascii 100)))
  (let
    (
      (new-ngo-id (+ (var-get ngo-counter) u1))
    )
    (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
    (asserts! (is-none (map-get? principal-to-ngo { principal-key: tx-sender })) ERR_ALREADY_EXISTS)
    
    (map-set ngos
      { ngo-id: new-ngo-id }
      {
        ngo-principal: tx-sender,
        name: name,
        is-active: true,
        total-beneficiaries: u0,
        total-disbursements: u0,
        registration-height: burn-block-height
      }
    )
    
    (map-set principal-to-ngo
      { principal-key: tx-sender }
      { ngo-id: new-ngo-id }
    )
    
    ;; Assign admin role to registering principal
    (map-set ngo-staff
      { staff-principal: tx-sender, ngo-id: new-ngo-id }
      {
        role: ROLE_ADMIN,
        is-active: true,
        assigned-height: burn-block-height
      }
    )
    
    (var-set ngo-counter new-ngo-id)
    (ok new-ngo-id)
  )
)

;; Add staff member to NGO
(define-public (add-staff (staff-principal principal) (ngo-id uint) (role uint))
  (let
    (
      (ngo-data (unwrap! (map-get? ngos { ngo-id: ngo-id }) ERR_NOT_FOUND))
    )
    (asserts! (has-role tx-sender ngo-id ROLE_ADMIN) ERR_UNAUTHORIZED)
    (asserts! (get is-active ngo-data) ERR_NGO_NOT_ACTIVE)
    (asserts! (or (is-eq role ROLE_ADMIN) (or (is-eq role ROLE_VERIFIER) (is-eq role ROLE_DISTRIBUTOR))) ERR_INVALID_ROLE)
    
    (map-set ngo-staff
      { staff-principal: staff-principal, ngo-id: ngo-id }
      {
        role: role,
        is-active: true,
        assigned-height: burn-block-height
      }
    )
    
    (ok true)
  )
)

;; Remove staff member
(define-public (remove-staff (staff-principal principal) (ngo-id uint))
  (let
    (
      (staff-data (unwrap! (map-get? ngo-staff { staff-principal: staff-principal, ngo-id: ngo-id }) ERR_NOT_FOUND))
    )
    (asserts! (has-role tx-sender ngo-id ROLE_ADMIN) ERR_UNAUTHORIZED)
    
    (map-set ngo-staff
      { staff-principal: staff-principal, ngo-id: ngo-id }
      (merge staff-data { is-active: false })
    )
    
    (ok true)
  )
)

;; Register a new beneficiary
(define-public (register-beneficiary (beneficiary-principal principal) (identity-hash (buff 32)) (ngo-id uint))
  (let
    (
      (new-beneficiary-id (+ (var-get beneficiary-counter) u1))
      (ngo-data (unwrap! (map-get? ngos { ngo-id: ngo-id }) ERR_NOT_FOUND))
    )
    (asserts! (has-any-role tx-sender ngo-id) ERR_UNAUTHORIZED)
    (asserts! (get is-active ngo-data) ERR_NGO_NOT_ACTIVE)
    (asserts! (is-none (map-get? principal-to-beneficiary { principal-key: beneficiary-principal })) ERR_ALREADY_EXISTS)
    (asserts! (is-none (map-get? identity-to-beneficiary { identity-hash: identity-hash })) ERR_ALREADY_EXISTS)
    
    (map-set beneficiaries
      { beneficiary-id: new-beneficiary-id }
      {
        beneficiary-principal: beneficiary-principal,
        identity-hash: identity-hash,
        ngo-id: ngo-id,
        verification-status: STATUS_PENDING,
        registered-height: burn-block-height,
        verified-height: u0,
        verified-by: none,
        family-unit-id: none,
        total-received: u0,
        last-disbursement-height: u0,
        is-active: true
      }
    )
    
    (map-set principal-to-beneficiary
      { principal-key: beneficiary-principal }
      { beneficiary-id: new-beneficiary-id }
    )
    
    (map-set identity-to-beneficiary
      { identity-hash: identity-hash }
      { beneficiary-id: new-beneficiary-id }
    )
    
    (map-set ngos
      { ngo-id: ngo-id }
      (merge ngo-data { total-beneficiaries: (+ (get total-beneficiaries ngo-data) u1) })
    )
    
    (var-set beneficiary-counter new-beneficiary-id)
    (ok new-beneficiary-id)
  )
)

;; Verify a beneficiary
(define-public (verify-beneficiary (beneficiary-id uint))
  (let
    (
      (beneficiary-data (unwrap! (map-get? beneficiaries { beneficiary-id: beneficiary-id }) ERR_NOT_FOUND))
      (ngo-id (get ngo-id beneficiary-data))
    )
    (asserts! (has-role tx-sender ngo-id ROLE_VERIFIER) ERR_UNAUTHORIZED)
    (asserts! (is-eq (get verification-status beneficiary-data) STATUS_PENDING) ERR_ALREADY_VERIFIED)
    (asserts! (get is-active beneficiary-data) ERR_INVALID_STATUS)
    
    (map-set beneficiaries
      { beneficiary-id: beneficiary-id }
      (merge beneficiary-data {
        verification-status: STATUS_VERIFIED,
        verified-height: burn-block-height,
        verified-by: (some tx-sender)
      })
    )
    
    (ok true)
  )
)

;; Update beneficiary status
(define-public (update-beneficiary-status (beneficiary-id uint) (new-status uint))
  (let
    (
      (beneficiary-data (unwrap! (map-get? beneficiaries { beneficiary-id: beneficiary-id }) ERR_NOT_FOUND))
      (ngo-id (get ngo-id beneficiary-data))
    )
    (asserts! (has-role tx-sender ngo-id ROLE_ADMIN) ERR_UNAUTHORIZED)
    (asserts! (or (is-eq new-status STATUS_VERIFIED) (or (is-eq new-status STATUS_SUSPENDED) (is-eq new-status STATUS_REVOKED))) ERR_INVALID_STATUS)
    
    (map-set beneficiaries
      { beneficiary-id: beneficiary-id }
      (merge beneficiary-data { verification-status: new-status })
    )
    
    (ok true)
  )
)

;; Configure a program
(define-public (configure-program 
    (ngo-id uint) 
    (program-id (string-ascii 50)) 
    (max-claims uint) 
    (max-amount uint) 
    (cooldown uint))
  (let
    (
      (ngo-data (unwrap! (map-get? ngos { ngo-id: ngo-id }) ERR_NOT_FOUND))
    )
    (asserts! (has-role tx-sender ngo-id ROLE_ADMIN) ERR_UNAUTHORIZED)
    (asserts! (get is-active ngo-data) ERR_NGO_NOT_ACTIVE)
    
    (map-set programs
      { ngo-id: ngo-id, program-id: program-id }
      {
        max-claims-per-beneficiary: max-claims,
        max-amount-per-claim: max-amount,
        cooldown-period: cooldown,
        is-active: true
      }
    )
    
    (ok true)
  )
)

;; Record a disbursement
(define-public (record-disbursement 
    (beneficiary-id uint) 
    (program-id (string-ascii 50)) 
    (amount uint) 
    (notes (string-ascii 200)))
  (let
    (
      (beneficiary-data (unwrap! (map-get? beneficiaries { beneficiary-id: beneficiary-id }) ERR_NOT_FOUND))
      (ngo-id (get ngo-id beneficiary-data))
      (program-config (unwrap! (map-get? programs { ngo-id: ngo-id, program-id: program-id }) ERR_NOT_FOUND))
      (existing-claims (default-to 
        { claim-count: u0, total-amount: u0, last-claim-height: u0 }
        (map-get? program-claims { beneficiary-id: beneficiary-id, program-id: program-id })
      ))
      (ngo-data (unwrap! (map-get? ngos { ngo-id: ngo-id }) ERR_NOT_FOUND))
      (new-disbursement-id (+ (var-get disbursement-counter) u1))
    )
    (asserts! (has-role tx-sender ngo-id ROLE_DISTRIBUTOR) ERR_UNAUTHORIZED)
    (asserts! (get is-active ngo-data) ERR_NGO_NOT_ACTIVE)
    (asserts! (get is-active program-config) ERR_NOT_FOUND)
    (asserts! (is-eq (get verification-status beneficiary-data) STATUS_VERIFIED) ERR_NOT_VERIFIED)
    (asserts! (get is-active beneficiary-data) ERR_INVALID_STATUS)
    (asserts! (> amount u0) ERR_INVALID_AMOUNT)
    (asserts! (<= amount (get max-amount-per-claim program-config)) ERR_INVALID_AMOUNT)
    (asserts! (< (get claim-count existing-claims) (get max-claims-per-beneficiary program-config)) ERR_DISBURSEMENT_LIMIT_REACHED)
    (asserts! (>= (- burn-block-height (get last-claim-height existing-claims)) (get cooldown-period program-config)) ERR_COOLDOWN_ACTIVE)
    
    ;; Record disbursement
    (map-set disbursements
      { disbursement-id: new-disbursement-id }
      {
        beneficiary-id: beneficiary-id,
        ngo-id: ngo-id,
        program-id: program-id,
        amount: amount,
        disbursed-by: tx-sender,
        disbursement-height: burn-block-height,
        notes: notes
      }
    )
    
    ;; Update program claims
    (map-set program-claims
      { beneficiary-id: beneficiary-id, program-id: program-id }
      {
        claim-count: (+ (get claim-count existing-claims) u1),
        total-amount: (+ (get total-amount existing-claims) amount),
        last-claim-height: burn-block-height
      }
    )
    
    ;; Update beneficiary record
    (map-set beneficiaries
      { beneficiary-id: beneficiary-id }
      (merge beneficiary-data {
        total-received: (+ (get total-received beneficiary-data) amount),
        last-disbursement-height: burn-block-height
      })
    )
    
    ;; Update NGO statistics
    (map-set ngos
      { ngo-id: ngo-id }
      (merge ngo-data { total-disbursements: (+ (get total-disbursements ngo-data) u1) })
    )
    
    (var-set disbursement-counter new-disbursement-id)
    (ok new-disbursement-id)
  )
)

;; Create family unit
(define-public (create-family-unit (head-beneficiary-id uint) (family-unit-id uint))
  (let
    (
      (beneficiary-data (unwrap! (map-get? beneficiaries { beneficiary-id: head-beneficiary-id }) ERR_NOT_FOUND))
      (ngo-id (get ngo-id beneficiary-data))
    )
    (asserts! (has-any-role tx-sender ngo-id) ERR_UNAUTHORIZED)
    (asserts! (is-none (get family-unit-id beneficiary-data)) ERR_ALREADY_EXISTS)
    
    (map-set family-units
      { family-unit-id: family-unit-id }
      {
        head-beneficiary-id: head-beneficiary-id,
        member-count: u1,
        created-height: burn-block-height
      }
    )
    
    (map-set beneficiaries
      { beneficiary-id: head-beneficiary-id }
      (merge beneficiary-data { family-unit-id: (some family-unit-id) })
    )
    
    (ok true)
  )
)

;; Add member to family unit
(define-public (add-family-member (beneficiary-id uint) (family-unit-id uint))
  (let
    (
      (beneficiary-data (unwrap! (map-get? beneficiaries { beneficiary-id: beneficiary-id }) ERR_NOT_FOUND))
      (family-data (unwrap! (map-get? family-units { family-unit-id: family-unit-id }) ERR_NOT_FOUND))
      (ngo-id (get ngo-id beneficiary-data))
    )
    (asserts! (has-any-role tx-sender ngo-id) ERR_UNAUTHORIZED)
    (asserts! (is-none (get family-unit-id beneficiary-data)) ERR_ALREADY_EXISTS)
    
    (map-set family-units
      { family-unit-id: family-unit-id }
      (merge family-data { member-count: (+ (get member-count family-data) u1) })
    )
    
    (map-set beneficiaries
      { beneficiary-id: beneficiary-id }
      (merge beneficiary-data { family-unit-id: (some family-unit-id) })
    )
    
    (ok true)
  )
)

;; Deactivate NGO
(define-public (deactivate-ngo (ngo-id uint))
  (let
    (
      (ngo-data (unwrap! (map-get? ngos { ngo-id: ngo-id }) ERR_NOT_FOUND))
    )
    (asserts! (is-contract-owner) ERR_UNAUTHORIZED)
    
    (map-set ngos
      { ngo-id: ngo-id }
      (merge ngo-data { is-active: false })
    )
    
    (ok true)
  )
)

;; Deactivate beneficiary
(define-public (deactivate-beneficiary (beneficiary-id uint))
  (let
    (
      (beneficiary-data (unwrap! (map-get? beneficiaries { beneficiary-id: beneficiary-id }) ERR_NOT_FOUND))
      (ngo-id (get ngo-id beneficiary-data))
    )
    (asserts! (has-role tx-sender ngo-id ROLE_ADMIN) ERR_UNAUTHORIZED)
    
    (map-set beneficiaries
      { beneficiary-id: beneficiary-id }
      (merge beneficiary-data { is-active: false })
    )
    
    (ok true)
  )
)

;; title: beneficiary-registry
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;


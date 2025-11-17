;; spulsar-custody-network

;; ========================================
;; ERROR DEFINITIONS
;; ========================================

(define-constant ERR_ASSET_NOT_FOUND (err u401))
(define-constant ERR_ALREADY_EXISTS (err u402))
(define-constant ERR_INVALID_NAME (err u403))
(define-constant ERR_INVALID_WEIGHT (err u404))
(define-constant ERR_NOT_AUTHORIZED (err u405))
(define-constant ERR_INVALID_LOCATION (err u406))
(define-constant ERR_NOT_AVAILABLE (err u407))
(define-constant ERR_ACCESS_DENIED (err u408))
(define-constant ERR_VALIDATION_ERROR (err u409))
(define-constant ERR_INVALID_ADDRESS (err u410))
(define-constant ERR_ALREADY_TRACKED (err u411))
(define-constant ERR_NOT_TRACKED (err u412))

;; ========================================
;; PRIVILEGED ADDRESSES
;; ========================================

(define-constant PROTOCOL_ADMIN tx-sender)

;; ========================================
;; GLOBAL STATE TRACKERS
;; ========================================

(define-data-var total-registered-assets uint u0)

;; ========================================
;; PRIMARY DATA STRUCTURES
;; ========================================

(define-map asset-records
  { asset-id: uint }
  {
    name-tag: (string-ascii 64),
    controller: principal,
    weight-metric: uint,
    created-at: uint,
    position-data: (string-ascii 32),
    notes-field: (string-ascii 128),
    tag-list: (list 10 (string-ascii 32))
  }
)

(define-map access-rights
  { asset-id: uint, accessor: principal }
  { 
    is-granted: bool,
    granted-by: principal,
    granted-at: uint
  }
)

(define-map user-watchlist
  { watcher: principal, asset-id: uint }
  {
    added-at: uint,
    modified-at: uint
  }
)

;; ========================================
;; VALIDATION UTILITIES
;; ========================================

(define-private (check-asset-exists (asset-id uint))
  (is-some (map-get? asset-records { asset-id: asset-id }))
)

(define-private (verify-controller (asset-id uint) (user principal))
  (match (map-get? asset-records { asset-id: asset-id })
    record (is-eq (get controller record) user)
    false
  )
)

(define-private (validate-address (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

(define-private (check-access-granted (asset-id uint) (user principal))
  (match (map-get? access-rights { asset-id: asset-id, accessor: user })
    access-data (get is-granted access-data)
    false
  )
)

(define-private (is-watching (asset-id uint) (user principal))
  (is-some (map-get? user-watchlist { watcher: user, asset-id: asset-id }))
)

(define-private (fetch-weight (asset-id uint))
  (default-to u0 
    (get weight-metric 
      (map-get? asset-records { asset-id: asset-id })
    )
  )
)

(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (validate-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)

;; ========================================
;; ASSET REGISTRATION OPERATIONS
;; ========================================

(define-public (register-new-asset 
  (name (string-ascii 64)) 
  (weight uint) 
  (location (string-ascii 32)) 
  (notes (string-ascii 128)) 
  (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get total-registered-assets) u1))
    )
    (asserts! (and (> (len name) u0) (< (len name) u65)) ERR_INVALID_NAME)
    (asserts! (and (> weight u0) (< weight u1000000000)) ERR_INVALID_WEIGHT)
    (asserts! (and (> (len location) u0) (< (len location) u33)) ERR_INVALID_LOCATION)
    (asserts! (and (> (len notes) u0) (< (len notes) u129)) ERR_INVALID_NAME)
    (asserts! (validate-tag-collection tags) ERR_INVALID_NAME)

    (map-insert asset-records
      { asset-id: next-id }
      {
        name-tag: name,
        controller: tx-sender,
        weight-metric: weight,
        created-at: block-height,
        position-data: location,
        notes-field: notes,
        tag-list: tags
      }
    )

    (map-insert access-rights
      { asset-id: next-id, accessor: tx-sender }
      { 
        is-granted: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )

    (var-set total-registered-assets next-id)
    (ok next-id)
  )
)

;; ========================================
;; ASSET MODIFICATION OPERATIONS
;; ========================================

(define-public (modify-asset-details 
  (asset-id uint) 
  (new-name (string-ascii 64)) 
  (new-weight uint) 
  (new-location (string-ascii 32)) 
  (new-notes (string-ascii 128)) 
  (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (record (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (check-asset-exists asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (is-eq (get controller record) tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (and (> (len new-name) u0) (< (len new-name) u65)) ERR_INVALID_NAME)
    (asserts! (and (> new-weight u0) (< new-weight u1000000000)) ERR_INVALID_WEIGHT)
    (asserts! (and (> (len new-location) u0) (< (len new-location) u33)) ERR_INVALID_LOCATION)
    (asserts! (and (> (len new-notes) u0) (< (len new-notes) u129)) ERR_INVALID_NAME)
    (asserts! (validate-tag-collection new-tags) ERR_INVALID_NAME)

    (map-set asset-records
      { asset-id: asset-id }
      (merge record { 
        name-tag: new-name, 
        weight-metric: new-weight, 
        position-data: new-location, 
        notes-field: new-notes, 
        tag-list: new-tags 
      })
    )
    (ok true)
  )
)

(define-public (remove-asset-record (asset-id uint))
  (let
    (
      (record (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (check-asset-exists asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (is-eq (get controller record) tx-sender) ERR_NOT_AUTHORIZED)

    (map-delete asset-records { asset-id: asset-id })
    (ok true)
  )
)

;; ========================================
;; CONTROLLER TRANSFER FUNCTIONS
;; ========================================

(define-public (transfer-control (asset-id uint) (new-controller principal))
  (let
    (
      (record (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (check-asset-exists asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (verify-controller asset-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq new-controller tx-sender)) ERR_VALIDATION_ERROR)
    (asserts! (validate-address new-controller) ERR_INVALID_ADDRESS)

    (map-set asset-records
      { asset-id: asset-id }
      (merge record { controller: new-controller })
    )

    (map-set access-rights
      { asset-id: asset-id, accessor: new-controller }
      {
        is-granted: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

(define-public (admin-override-control 
  (asset-id uint) 
  (replacement-controller principal) 
  (reason (string-ascii 64)))
  (let
    (
      (record (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender PROTOCOL_ADMIN) ERR_NOT_AUTHORIZED)
    (asserts! (check-asset-exists asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (validate-address replacement-controller) ERR_INVALID_ADDRESS)
    (asserts! (and (> (len reason) u0) (< (len reason) u65)) ERR_INVALID_NAME)
    (asserts! (not (is-eq replacement-controller (get controller record))) ERR_VALIDATION_ERROR)

    (map-set asset-records
      { asset-id: asset-id }
      (merge record { controller: replacement-controller })
    )

    (map-set access-rights
      { asset-id: asset-id, accessor: replacement-controller }
      {
        is-granted: true,
        granted-by: PROTOCOL_ADMIN,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; ACCESS CONTROL MANAGEMENT
;; ========================================

(define-public (grant-access (asset-id uint) (user principal))
  (let
    (
      (record (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (check-asset-exists asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (verify-controller asset-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq user tx-sender)) ERR_VALIDATION_ERROR)

    (map-set access-rights
      { asset-id: asset-id, accessor: user }
      { 
        is-granted: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-access (asset-id uint) (user principal))
  (let
    (
      (record (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
      (access-data (unwrap! (map-get? access-rights { asset-id: asset-id, accessor: user }) ERR_NOT_AUTHORIZED))
    )
    (asserts! (check-asset-exists asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (verify-controller asset-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (not (is-eq user tx-sender)) ERR_VALIDATION_ERROR)

    (map-delete access-rights { asset-id: asset-id, accessor: user })

    (if (is-watching asset-id user)
      (map-delete user-watchlist { watcher: user, asset-id: asset-id })
      true
    )
    (ok true)
  )
)

(define-public (clear-all-access (asset-id uint))
  (let
    (
      (record (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (check-asset-exists asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (verify-controller asset-id tx-sender) ERR_NOT_AUTHORIZED)

    (map-set access-rights
      { asset-id: asset-id, accessor: tx-sender }
      { 
        is-granted: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; WATCHLIST FUNCTIONALITY
;; ========================================

(define-public (add-to-watchlist (asset-id uint))
  (let
    (
      (record (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (check-asset-exists asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (check-access-granted asset-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-watching asset-id tx-sender)) ERR_ALREADY_TRACKED)

    (map-insert user-watchlist
      { watcher: tx-sender, asset-id: asset-id }
      {
        added-at: block-height,
        modified-at: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-from-watchlist (asset-id uint))
  (let
    (
      (record (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (check-asset-exists asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (is-watching asset-id tx-sender) ERR_NOT_TRACKED)

    (map-delete user-watchlist { watcher: tx-sender, asset-id: asset-id })
    (ok true)
  )
)

;; ========================================
;; AUTHENTICATION PROTOCOL
;; ========================================

(define-public (execute-auth-check 
  (asset-id uint) 
  (auth-value uint) 
  (operation-name (string-ascii 32)))
  (let
    (
      (record (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
      (access-data (unwrap! (map-get? access-rights { asset-id: asset-id, accessor: tx-sender }) ERR_ACCESS_DENIED))
      (hash-result (+ asset-id block-height (get weight-metric record)))
    )
    (asserts! (check-asset-exists asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (check-access-granted asset-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (and (> (len operation-name) u0) (< (len operation-name) u33)) ERR_INVALID_NAME)
    (asserts! (> auth-value u0) ERR_VALIDATION_ERROR)
    (asserts! (is-eq (mod hash-result u1000) (mod auth-value u1000)) ERR_VALIDATION_ERROR)

    (map-set access-rights
      { asset-id: asset-id, accessor: tx-sender }
      (merge access-data { granted-at: block-height })
    )

    (ok hash-result)
  )
)

;; ========================================
;; ACTIVITY LOGGING
;; ========================================

(define-public (record-activity 
  (asset-id uint) 
  (activity-type (string-ascii 32)) 
  (activity-details (string-ascii 96)))
  (let
    (
      (record (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (check-asset-exists asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (check-access-granted asset-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (and (> (len activity-type) u0) (< (len activity-type) u33)) ERR_INVALID_NAME)
    (asserts! (and (> (len activity-details) u0) (< (len activity-details) u97)) ERR_INVALID_NAME)

    (map-set access-rights
      { asset-id: asset-id, accessor: tx-sender }
      { 
        is-granted: true,
        granted-by: tx-sender,
        granted-at: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; INTEGRITY VALIDATION
;; ========================================

(define-public (validate-asset-integrity (asset-id uint))
  (let
    (
      (record (unwrap! (map-get? asset-records { asset-id: asset-id }) ERR_ASSET_NOT_FOUND))
      (controller-access (map-get? access-rights { asset-id: asset-id, accessor: (get controller record) }))
    )
    (asserts! (check-asset-exists asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (verify-controller asset-id tx-sender) ERR_NOT_AUTHORIZED)
    (asserts! (is-some controller-access) ERR_ACCESS_DENIED)
    (asserts! (and (> (len (get name-tag record)) u0) (< (len (get name-tag record)) u65)) ERR_INVALID_NAME)
    (asserts! (and (> (get weight-metric record) u0) (< (get weight-metric record) u1000000000)) ERR_INVALID_WEIGHT)
    (asserts! (and (> (len (get position-data record)) u0) (< (len (get position-data record)) u33)) ERR_INVALID_LOCATION)
    (asserts! (and (> (len (get notes-field record)) u0) (< (len (get notes-field record)) u129)) ERR_INVALID_NAME)
    (asserts! (validate-tag-collection (get tag-list record)) ERR_INVALID_NAME)

    (ok true)
  )
)



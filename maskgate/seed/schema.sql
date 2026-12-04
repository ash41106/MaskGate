-- MaskGate synthetic bank schema (9 tables). Dialect-neutral; transpiled per backend with sqlglot.
-- All data is synthetic. Some column names are deliberately misleading (see generate.py).

CREATE TABLE branches (
    branch_id      INTEGER PRIMARY KEY,
    branch_name    VARCHAR(120) NOT NULL,
    ifsc           VARCHAR(11) NOT NULL,
    city           VARCHAR(60),
    state          VARCHAR(60),
    contact_phone  VARCHAR(20)
);

CREATE TABLE customers (
    cust_id        INTEGER PRIMARY KEY,
    customer_uid   VARCHAR(36) NOT NULL,
    full_name      VARCHAR(120) NOT NULL,
    email          VARCHAR(160),
    phone          VARCHAR(20),
    dob            DATE,
    address        VARCHAR(255),
    city           VARCHAR(60),
    pincode        VARCHAR(6),
    annual_income  DECIMAL(14, 2),
    branch_id      INTEGER REFERENCES branches (branch_id),
    created_at     TIMESTAMP
);

CREATE TABLE kyc (
    kyc_id         INTEGER PRIMARY KEY,
    cust_id        INTEGER NOT NULL REFERENCES customers (cust_id),
    aadhaar_no     VARCHAR(14),
    pan_no         VARCHAR(10),
    kyc_status     VARCHAR(20),
    verified_on    DATE
);

CREATE TABLE accounts (
    account_id     INTEGER PRIMARY KEY,
    cust_id        INTEGER NOT NULL REFERENCES customers (cust_id),
    account_no     VARCHAR(18) NOT NULL,
    account_type   VARCHAR(20),
    ifsc           VARCHAR(11),
    balance        DECIMAL(16, 2),
    nominee_name   VARCHAR(120),
    status         VARCHAR(12),
    opened_on      DATE
);

CREATE TABLE cards (
    card_id        INTEGER PRIMARY KEY,
    account_id     INTEGER NOT NULL REFERENCES accounts (account_id),
    cust_id        INTEGER NOT NULL REFERENCES customers (cust_id),
    card_no        VARCHAR(23) NOT NULL,
    card_type      VARCHAR(12),
    cvv            VARCHAR(4),
    expiry         VARCHAR(7),
    credit_limit   DECIMAL(14, 2),
    status         VARCHAR(12)
);

CREATE TABLE transactions (
    txn_id           INTEGER PRIMARY KEY,
    account_id       INTEGER NOT NULL REFERENCES accounts (account_id),
    txn_date         TIMESTAMP NOT NULL,
    txn_type         VARCHAR(10),
    channel          VARCHAR(12),
    amount           DECIMAL(14, 2),
    balance_after    DECIMAL(16, 2),
    merchant         VARCHAR(80),
    counterparty_upi VARCHAR(80),
    ref_no           VARCHAR(23),
    txn_reference    VARCHAR(12),
    order_id         VARCHAR(16)
);

CREATE TABLE support_tickets (
    ticket_id      INTEGER PRIMARY KEY,
    cust_id        INTEGER NOT NULL REFERENCES customers (cust_id),
    created_at     TIMESTAMP,
    channel        VARCHAR(12),
    category       VARCHAR(30),
    subject        VARCHAR(120),
    description    TEXT,
    status         VARCHAR(12),
    priority       VARCHAR(8)
);

CREATE TABLE beneficiaries (
    beneficiary_id         INTEGER PRIMARY KEY,
    cust_id                INTEGER NOT NULL REFERENCES customers (cust_id),
    beneficiary_name       VARCHAR(120),
    beneficiary_account_no VARCHAR(18),
    beneficiary_ifsc       VARCHAR(11),
    upi_id                 VARCHAR(80),
    nickname               VARCHAR(40),
    transfer_limit         DECIMAL(14, 2),
    added_on               DATE
);

CREATE TABLE loans (
    loan_id            INTEGER PRIMARY KEY,
    cust_id            INTEGER NOT NULL REFERENCES customers (cust_id),
    account_id         INTEGER REFERENCES accounts (account_id),
    loan_type          VARCHAR(20),
    principal_amount   DECIMAL(14, 2),
    tenure_months      INTEGER,
    emi_amount         DECIMAL(12, 2),
    outstanding_amount DECIMAL(14, 2),
    cibil_score        INTEGER,
    monthly_salary     DECIMAL(12, 2),
    status             VARCHAR(12),
    disbursed_on       DATE
);

-- Indexes on foreign keys (as a real core-banking schema would have)
CREATE INDEX ix_customers_branch ON customers (branch_id);
CREATE INDEX ix_kyc_cust ON kyc (cust_id);
CREATE INDEX ix_accounts_cust ON accounts (cust_id);
CREATE INDEX ix_cards_cust ON cards (cust_id);
CREATE INDEX ix_cards_account ON cards (account_id);
CREATE INDEX ix_txn_account ON transactions (account_id);
CREATE INDEX ix_tickets_cust ON support_tickets (cust_id);
CREATE INDEX ix_benef_cust ON beneficiaries (cust_id);
CREATE INDEX ix_loans_cust ON loans (cust_id);

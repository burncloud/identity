CREATE TABLE customer_types (
    account TEXT NOT NULL,
    customer_type TEXT NOT NULL,
    CONSTRAINT customer_types_pkey PRIMARY KEY (account),
    CONSTRAINT customer_types_value_check CHECK (customer_type IN ('cheapest', 'stable', 'quality'))
);

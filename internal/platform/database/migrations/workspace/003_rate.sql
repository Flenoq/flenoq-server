CREATE TABLE smtp_rate (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 next_at timestamptz NOT NULL
);

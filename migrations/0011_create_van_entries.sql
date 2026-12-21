CREATE TABLE van_entries (
    id            UUID PRIMARY KEY,
    entry_date    DATE NOT NULL,
    description   TEXT NOT NULL,
    amount_cents  BIGINT NOT NULL CHECK (amount_cents <> 0),   -- negative: expense
    document_id   UUID REFERENCES van_documents(id),           -- blocks deleting a linked document
    created_by    TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX van_entries_document_id ON van_entries (document_id);

-- The file itself is stored in VAN_FILES_DIR under its id.
CREATE TABLE van_documents (
    id             UUID PRIMARY KEY,
    title          TEXT NOT NULL,
    category       TEXT NOT NULL,
    document_date  DATE,
    mime_type      TEXT NOT NULL,
    size_bytes     BIGINT NOT NULL,
    uploaded_by    TEXT NOT NULL,
    uploaded_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One row per filled-in field; the list of fields is in src/van/vehicle.rs.
CREATE TABLE van_vehicle (
    field  TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);

CREATE TABLE van_due_dates (
    id      UUID PRIMARY KEY,
    label   TEXT NOT NULL,
    due_on  DATE NOT NULL
);

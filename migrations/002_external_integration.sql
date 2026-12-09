-- External storefront / merchant integration boundary columns
ALTER TABLE invoices ADD COLUMN return_url TEXT;
ALTER TABLE invoices ADD COLUMN metadata_json TEXT;

CREATE INDEX IF NOT EXISTS idx_invoices_external_id
    ON invoices (network, external_id);

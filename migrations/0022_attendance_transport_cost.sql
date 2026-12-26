ALTER TABLE staff
    ADD COLUMN transport_cost_configured INTEGER NOT NULL DEFAULT 0
    CHECK (transport_cost_configured IN (0, 1));

-- Preserve an explicit nonzero legacy amount. Zero cannot be distinguished from
-- an omitted value in the old schema, so leave it unset until an admin saves it.
UPDATE staff
SET transport_cost_configured = 1
WHERE transport_cost <> 0;

ALTER TABLE attendance
    ADD COLUMN transport_cost NUMERIC(12, 2)
    CHECK (transport_cost IS NULL OR transport_cost >= 0);

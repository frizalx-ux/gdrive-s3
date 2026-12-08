-- Per-user monthly data-transfer accounting for the test-phase bandwidth cap.
CREATE TABLE IF NOT EXISTS bandwidth_usage (
    user_id TEXT NOT NULL,
    year_month TEXT NOT NULL,
    bytes_up INTEGER NOT NULL DEFAULT 0,
    bytes_down INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_id, year_month)
);

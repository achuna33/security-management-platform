ALTER TABLE systems ADD COLUMN business_line_id BIGINT NULL;

ALTER TABLE systems
    ADD INDEX idx_system_business_line_id (business_line_id),
    ADD CONSTRAINT fk_system_business_line FOREIGN KEY (business_line_id) REFERENCES business_lines(id);

UPDATE systems s
INNER JOIN business_lines bl ON s.business_line = bl.name AND bl.type = 'business_line'
SET s.business_line_id = bl.id
WHERE s.business_line_id IS NULL;

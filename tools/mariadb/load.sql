-- Нагрузка для трассы MariaDB (tools/db-trace.sh): то, ради чего берётся
-- серверная СУБД, — транзакции, блокировки строк, процедуры, ALTER, сортировка
-- с временной таблицей, JSON.
CREATE DATABASE IF NOT EXISTS app;
USE app;
CREATE TABLE IF NOT EXISTS account (id INT PRIMARY KEY, owner VARCHAR(64), balance DECIMAL(12,2), meta JSON, KEY (owner)) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS ledger (id BIGINT AUTO_INCREMENT PRIMARY KEY, src INT, dst INT, amount DECIMAL(12,2), at TIMESTAMP DEFAULT CURRENT_TIMESTAMP) ENGINE=InnoDB;
DELIMITER //
CREATE OR REPLACE PROCEDURE transfer(a INT, b INT, x DECIMAL(12,2))
BEGIN
  START TRANSACTION;
  SELECT balance FROM account WHERE id IN (a, b) FOR UPDATE;
  UPDATE account SET balance = balance - x WHERE id = a;
  UPDATE account SET balance = balance + x WHERE id = b;
  INSERT INTO ledger (src, dst, amount) VALUES (a, b, x);
  COMMIT;
END//
DELIMITER ;
INSERT IGNORE INTO account SELECT seq, CONCAT('user', seq % 500), 1000, JSON_OBJECT('tier', seq % 3) FROM seq_1_to_5000;
ALTER TABLE account ADD COLUMN IF NOT EXISTS note VARCHAR(32) DEFAULT '';
SELECT owner, SUM(balance) s, COUNT(*) FROM account GROUP BY owner ORDER BY s DESC, owner LIMIT 5;
SELECT JSON_VALUE(meta, '$.tier') t, COUNT(*) FROM account GROUP BY t;

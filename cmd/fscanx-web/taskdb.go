package main

// 业务库 fscanx.db（开源基础版最小子集）：仅承载字典域所需的项目上下文与 dicts 表。
// 派生自内部版 BL-WEB-001 v1 与 BL-BRUTE-002 v6 的最小子集——任务/资产/tag/代理/笔记/
// 探测历史等域不随开源基础 web 发布（维护端定位=指纹库/POC 库/绑定编辑与调试+字典管理）。
// 与全局配置库（finger.db/catalog.db）分层；二进制旁建库，WAL 模式。
//
// 版本化迁移：schema_version 表 + 逐版本 DDL 数组，重复启动幂等。开源版迁移序号
// 独立计数（v1 projects / v2 dicts），与内部版版本号不互认——开源库不承接内部库升级。

import (
	"database/sql"
	"fmt"
	"path/filepath"

	_ "modernc.org/sqlite"
)

// taskMigrations 逐版本 DDL（下标 i 对应版本 i+1）。
var taskMigrations = []string{`
CREATE TABLE projects (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	name       TEXT NOT NULL UNIQUE,
	note       TEXT NOT NULL DEFAULT '',
	owner      TEXT NOT NULL DEFAULT 'admin',
	created_at INTEGER NOT NULL
);
`,
	// v2（源自内部版 BL-BRUTE-002 v6 原样 DDL）：dicts 自定义弱口令字典（按项目隔离，
	// 随项目级联删除）。service=''=通用；service=规范协议键=服务专属（仅承载用户名）。
	`CREATE TABLE dicts (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	project_id  INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	service     TEXT NOT NULL DEFAULT '',
	name        TEXT NOT NULL,
	usernames   TEXT NOT NULL DEFAULT '[]',
	passwords   TEXT NOT NULL DEFAULT '[]',
	user_count  INTEGER NOT NULL DEFAULT 0,
	pass_count  INTEGER NOT NULL DEFAULT 0,
	created_at  INTEGER NOT NULL,
	UNIQUE(project_id, name)
);
CREATE INDEX idx_dicts_project ON dicts(project_id, id);`,
}

// openTaskDB 打开（必要时建库+迁移）fscanx.db，并确保默认项目存在（id=1——
// api_dict 全端点强制 project_id，默认项目种子=开箱即用的字典上下文）。
// foreign_keys/busy_timeout 是每连接属性——经 DSN _pragma 下发，WAL 为文件级持久属性。
func openTaskDB(dbPath string) (*sql.DB, error) {
	dsn := "file:" + filepath.ToSlash(dbPath) + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // 串行化访问（仓库既有 DB 惯例）
	var dummy string
	if err := db.QueryRow(`PRAGMA journal_mode=WAL`).Scan(&dummy); err != nil {
		db.Close()
		return nil, fmt.Errorf("开启 WAL 失败: %w", err)
	}
	if err := migrateTaskDB(db); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`INSERT OR IGNORE INTO projects(id, name, note, created_at)
		VALUES (1, '默认项目', '', strftime('%s','now'))`); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// migrateTaskDB 逐版本应用未执行的迁移（schema_version 多行记录历史，MAX 取当前版本）。
func migrateTaskDB(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)`); err != nil {
		return err
	}
	var v int
	if err := db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_version`).Scan(&v); err != nil {
		return err
	}
	for i := v; i < len(taskMigrations); i++ {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(taskMigrations[i]); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("业务库迁移到版本 %d 失败: %w", i+1, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_version(version) VALUES (?)`, i+1); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// projectExists 项目存在性校验（api_dict 入参守卫；原内部版实现随资产域移除，此处补最小版）。
func projectExists(db *sql.DB, id int64) bool {
	var one int
	return db.QueryRow(`SELECT 1 FROM projects WHERE id = ?`, id).Scan(&one) == nil
}

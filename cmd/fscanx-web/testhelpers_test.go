package main

// 开源基础版测试助手（派生自内部版 taskengine_test.go / auth_test.go / api_assets_test.go
// 的最小子集）：任务引擎与登录认证不随开源基础 web 发布——newMinimalTestServer 只建
// 最小 server（taskDB：projects+dicts）；postJSON/unwrapEnvelope 为通用 handler 助手。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// newMinimalTestServer 最小测试 server：独立临时 fscanx.db（含默认项目种子），无任务引擎。
func newMinimalTestServer(t *testing.T) *server {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "fscanx.db")
	db, err := openTaskDB(dbPath)
	if err != nil {
		t.Fatalf("openTaskDB: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return &server{taskDB: db}
}

// postJSON 通用 handler POST 助手（Content-Type application/json）。
func postJSON(t *testing.T, handler http.HandlerFunc, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/test", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

// unwrapEnvelope 解开 writeJSON 的 {code,data} 信封（内部版 api_assets_test.go 同名助手移植）。
func unwrapEnvelope(t *testing.T, w *httptest.ResponseRecorder, v interface{}) {
	t.Helper()
	var env struct {
		Code int             `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("响应非信封 JSON: %v (%s)", err, w.Body.String())
	}
	if err := json.Unmarshal(env.Data, v); err != nil {
		t.Fatalf("解包 data 失败: %v (%s)", err, w.Body.String())
	}
}

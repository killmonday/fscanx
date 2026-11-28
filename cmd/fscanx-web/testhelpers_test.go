package main

// 开源基础版测试助手（最小子集）：postJSON/unwrapEnvelope 为通用 handler 助手，
// newMinimalTestServer 返回空 server（handler 测试按需自建依赖）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// newMinimalTestServer 最小测试 server（空依赖；需要 DB 的测试自建）。
func newMinimalTestServer(t *testing.T) *server {
	t.Helper()
	return &server{}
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

// unwrapEnvelope 解开 writeJSON 的 {code,data} 信封（语义取自被摘除域的既有同名助手）。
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

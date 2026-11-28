package main

// BL-FP-006 表单序列化契约单测：① serializeFingerEntry 输出与旧 MarshalIndent 路径
// "还原 HTML 转义后逐字节相等"（仅消除 <>& unicode 转义污染，缩进/键序零漂移）
// ② goby logic 悬空引用拒绝（is_equal=false 的排除 label 同样计入引用集合）。

import (
	"encoding/json"
	"strings"
	"testing"
)

// gobyEntryFixture feature 含 <>&（HFS e 特征同形态），logic 引用含排除条件 label。
const gobyEntryFixture = `{"name":"T","logic":"a&&b","rule":[` +
	`{"label":"a","feature":"<a href=\"http://x/y?a=1&b=2\">X</a>","is_equal":true},` +
	`{"label":"b","feature":"Server: T","is_equal":false}]}`

func TestSerializeFingerEntryNoHTMLEscape(t *testing.T) {
	// 强契约：还原 MarshalIndent 输出中的 HTML 转义后，与新路径输出逐字节相等——
	// 证明本修复除转义外零漂移（缩进/键序与既有行为完全一致）
	var e gobyEntrySchema
	if err := json.Unmarshal([]byte(gobyEntryFixture), &e); err != nil {
		t.Fatal(err)
	}
	mi, err := json.MarshalIndent(&e, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	// json 转义序列用 rune(92) 拼接构造（避免源码中出现反斜杠+u 字面，见 plans 决策记录）
	bs := string(rune(92))
	escLT, escGT, escAMP := bs+"u003c", bs+"u003e", bs+"u0026"
	want := strings.NewReplacer(escLT, "<", escGT, ">", escAMP, "&").Replace(string(mi))

	got, err := serializeFingerEntry("goby", json.RawMessage(gobyEntryFixture))
	if err != nil {
		t.Fatalf("goby 序列化失败: %v", err)
	}
	for _, esc := range []string{escLT, escGT, escAMP} {
		if strings.Contains(got, esc) {
			t.Fatalf("goby 输出含 HTML 转义 %s:\n%s", esc, got)
		}
	}
	if got != want {
		t.Fatalf("goby 除转义外出现漂移:\n got %q\nwant %q", got, want)
	}

	// fingers_http 分支：link/tag 含 <>& 同样字面保留
	fingersEntry := json.RawMessage(`{"name":"T2","link":"http://x/?a=1&b=2","rule":[{"favicon":{"md5":"abc"}}],"tag":["a<b>"]}`)
	out2, err := serializeFingerEntry("fingers_http", fingersEntry)
	if err != nil {
		t.Fatalf("fingers_http 序列化失败: %v", err)
	}
	for _, esc := range []string{escLT, escGT, escAMP} {
		if strings.Contains(out2, esc) {
			t.Fatalf("fingers_http 输出含 HTML 转义 %s:\n%s", esc, out2)
		}
	}
	if !strings.Contains(out2, `"link": "http://x/?a=1&b=2"`) || !strings.Contains(out2, `"a<b>"`) {
		t.Fatalf("fingers_http 字面字符丢失:\n%s", out2)
	}
}

func TestSerializeFingerEntryDanglingLogic(t *testing.T) {
	// logic 引用不存在的 label c → 拒绝且报错指明 label
	bad := json.RawMessage(`{"name":"T","logic":"a&&c","rule":[{"label":"a","feature":"fa","is_equal":true}]}`)
	_, err := serializeFingerEntry("goby", bad)
	if err == nil {
		t.Fatal("悬空 logic 未被拒绝")
	}
	if !strings.Contains(err.Error(), "label c") {
		t.Fatalf("报错未指明悬空 label: %v", err)
	}
	// is_equal=false 的排除条件 label 同样计入引用集合（HFS 的 f/g/h 用法）
	ok := json.RawMessage(`{"name":"T","logic":"a&&b","rule":[` +
		`{"label":"a","feature":"fa","is_equal":true},` +
		`{"label":"b","feature":"fb","is_equal":false}]}`)
	if _, err := serializeFingerEntry("goby", ok); err != nil {
		t.Fatalf("合法 logic（含排除条件 label）被误拒: %v", err)
	}
	// 词法对齐：logic 含数字时提取在数字处截断（'za' 的 logic 写作 'za1' 悬空的是 'za'），
	// 且数字本身由非法字符校验拦截
	digitLogic := json.RawMessage(`{"name":"T","logic":"za1","rule":[{"label":"za","feature":"fa","is_equal":true}]}`)
	if _, err := serializeFingerEntry("goby", digitLogic); err == nil || !strings.Contains(err.Error(), "非法字符") {
		t.Fatalf("logic 含数字未被非法字符校验拦截: %v", err)
	}
}

func TestSerializeFingerEntryLabelLexeme(t *testing.T) {
	// 数字 label 拒绝（引擎标识符词法为字母/下划线）
	digit := json.RawMessage(`{"name":"T","logic":"a","rule":[{"label":"a1","feature":"fa","is_equal":true}]}`)
	_, err := serializeFingerEntry("goby", digit)
	if err == nil || !strings.Contains(err.Error(), "不合法") {
		t.Fatalf("数字 label 未被拒绝: %v", err)
	}
	// 下划线 label 合法；双字母 label 合法（za 系列先例）；26+ 规则场景词法不设上限
	ok := json.RawMessage(`{"name":"T","logic":"_x&&za","rule":[` +
		`{"label":"_x","feature":"fa","is_equal":true},` +
		`{"label":"za","feature":"fb","is_equal":true}]}`)
	if _, err := serializeFingerEntry("goby", ok); err != nil {
		t.Fatalf("下划线/双字母 label 被误拒: %v", err)
	}
	// fingers_http 分支无 label 词法约束（其 rule 项是 favicon 结构），不受影响
	fingersOK := json.RawMessage(`{"name":"T2","rule":[{"favicon":{"md5":"abc"}}]}`)
	if _, err := serializeFingerEntry("fingers_http", fingersOK); err != nil {
		t.Fatalf("fingers_http 被误拦: %v", err)
	}
}

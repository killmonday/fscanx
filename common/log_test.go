package common

import (
	"bytes"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/fatih/color"
)

// captureColor 重定向 fatih/color 输出到缓冲并强制保留色码（BL-FOC-006）：
// go test 下 stdout 非 TTY，库自动置 NoColor=true 剥掉全部 ANSI 码，断言会空转。
func captureColor(t *testing.T, fn func()) string {
	t.Helper()
	oldOut, oldNo := color.Output, color.NoColor
	color.Output = &bytes.Buffer{}
	color.NoColor = false
	os.Unsetenv("NO_COLOR")
	defer func() {
		color.Output, color.NoColor = oldOut, oldNo
	}()
	fn()
	return color.Output.(*bytes.Buffer).String()
}

// 无 focus 的指纹段必须走原 Println 路径，输出与旧渲染逐字节一致（Contains 门控零变化）
func TestPrintFpsTailNoFocus(t *testing.T) {
	white := color.New(color.FgWhite)
	red := color.New(color.FgRed)
	got := captureColor(t, func() {
		printFpsTail("[php], [nginx], [Cert:cn]", white, red)
	})
	if want := "\x1b[37m[php], [nginx], [Cert:cn]\n\x1b[0m"; got != want {
		t.Fatalf("无 focus 段输出与旧渲染不一致:\n got %q\nwant %q", got, want)
	}
}

// focus token（[* 前缀）被红码精确包裹，普通 token 与分隔符保持底色
func TestPrintFpsTailFocusRed(t *testing.T) {
	white := color.New(color.FgWhite)
	red := color.New(color.FgRed)
	got := captureColor(t, func() {
		printFpsTail("[php], [*若依-RuoYi], [Cert:cn]", white, red)
	})
	if !strings.Contains(got, "\x1b[31m[*若依-RuoYi]\x1b[0m") {
		t.Fatalf("focus token 未被红色码包裹: %q", got)
	}
	if n := strings.Count(got, "\x1b[31m"); n != 1 {
		t.Fatalf("红码出现 %d 次，期望 1: %q", n, got)
	}
	if !strings.Contains(got, "\x1b[37m[php]\x1b[0m") || !strings.Contains(got, "\x1b[37m[Cert:cn]\x1b[0m") {
		t.Fatalf("普通 token 底色被改变: %q", got)
	}
	if !strings.HasSuffix(got, "\n") {
		t.Fatalf("行尾缺换行: %q", got)
	}
}

// focus 在段首/段尾边界（含 cyan 交替分支、带版本形态）
func TestPrintFpsTailFocusEdges(t *testing.T) {
	cyan := color.New(color.FgCyan)
	red := color.New(color.FgRed)
	got := captureColor(t, func() {
		printFpsTail("[*shiro:1.2.4], [nginx]", cyan, red)
	})
	if !strings.HasPrefix(got, "\x1b[31m[*shiro:1.2.4]\x1b[0m") {
		t.Fatalf("段首 focus token 未红: %q", got)
	}
	got = captureColor(t, func() {
		printFpsTail("[nginx], [*若依管理系统]", cyan, red)
	})
	if !strings.HasSuffix(got, "\x1b[31m[*若依管理系统]\x1b[0m\n") {
		t.Fatalf("段尾 focus token 未红: %q", got)
	}
}

// 3 段 DC banner 行（portscan.go:201）：Join(slice[3:]) 得空串，走原路径不 panic
func TestPrintFpsTailEmptySeg(t *testing.T) {
	white := color.New(color.FgWhite)
	red := color.New(color.FgRed)
	got := captureColor(t, func() {
		printFpsTail("", white, red)
	})
	if want := "\x1b[37m\n\x1b[0m"; got != want {
		t.Fatalf("空段输出异常:\n got %q\nwant %q", got, want)
	}
}

// BL-POC-013 并发回归锚：LogSuccess/LogError 多 goroutine 并发调用（POC 并发命中
// CheckMultiPoc 双 worker 同瞬落地的放大形态）。修复前 LogSucTime/LogErrTime 为裸
// int64 全局，-race 必报 write/write；修复后原子化，本测试稳定绿。
func TestLogTimeGlobalsConcurrentNoRace(t *testing.T) {
	// 不触碰 Silent 等打印开关全局：SaveLog goroutine 与包 init 同生命周期读它，
	// 测试期写入会引入第二处竞争（Silent 为启动期单次写——flag 绑定，产品路径无并发写，
	// 同源隐患记 BL-POC-013 状态记录不在本 item 范围）。测试输出噪声可接受。
	// WaitTime 局部置值：让 LogError 走 WaitTime!=0 分支（LogErrTime 唯一 Load/Store 路径），
	// 锚覆盖全部原子点；写发生在 goroutine 创建前（happen-before），无新增竞争
	oldWait := WaitTime
	WaitTime = 1
	defer func() { WaitTime = oldWait }()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				LogSuccess("[+] Product http://127.0.0.1:%d\t200\t(并发锚)\t[nginx]", n)
				LogError("锚定噪声")
			}
		}(i)
	}
	wg.Wait()
	// 排干 SaveLog 队列（LogWG 每消费一条 Done）：不排干则锚测试结束后 SaveLog 仍在
	// 打印（withProgress 触碰进度状态），与后续 progress 测试互踩——测试隔离要求。
	LogWG.Wait()
}

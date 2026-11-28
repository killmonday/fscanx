package PocScan

// BL-POC-010 验收测试：智能定向命中名单一轮并发执行——同名单请求数与基线一致 /
// 单目标耗时较串行基线显著下降（固定延迟目标复现串并差）/ 单目标瞬时并发 ≤8 实测。

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/killmonday/fscanx/PocScan/lib"
	"github.com/killmonday/fscanx/common"
)

// slowTarget 每请求固定延迟 120ms 的目标（串行 8 请求基线 ≈960ms，8 并发 ≈120ms，
// 差异可稳定复现——低延迟目标上串并差不可测，立项审查 M1）。
func slowTarget(t *testing.T, hits, peak *atomic.Int64) *httptest.Server {
	t.Helper()
	var inFlight atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			old := peak.Load()
			if cur <= old || peak.CompareAndSwap(old, cur) {
				break
			}
		}
		time.Sleep(120 * time.Millisecond)
		inFlight.Add(-1)
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// fakePocs 构造 n 个最小 Poc（各发 1 请求；Expression "false" 判否不产成功输出）。
func fakePocs(n int) []*lib.Poc {
	out := make([]*lib.Poc, n)
	for i := range out {
		out[i] = &lib.Poc{
			Name:  "poc-bound-" + string(rune('A'+i)),
			Rules: []lib.Rules{{Method: "GET", Path: "/", Expression: "false"}},
		}
	}
	return out
}

// withAllPocs 测试期替换全局 AllPocs（保存/恢复防污染其他用例）。
func withAllPocs(t *testing.T, pocs []*lib.Poc) {
	t.Helper()
	old := AllPocs
	AllPocs = pocs
	t.Cleanup(func() { AllPocs = old })
}

// 验收 1：同名单总请求数与基线一致（=名单数）+ 单目标耗时显著低于串行基线。
func TestExecuteBoundPocsConcurrent(t *testing.T) {
	lib.Inithttp()
	var hits, peak atomic.Int64
	srv := slowTarget(t, &hits, &peak)
	withAllPocs(t, fakePocs(8))
	names := []string{"poc-bound-A", "poc-bound-B", "poc-bound-C", "poc-bound-D",
		"poc-bound-E", "poc-bound-F", "poc-bound-G", "poc-bound-H"}
	start := time.Now()
	executeBoundPocs(srv.URL, names)
	cost := time.Since(start)
	// 请求数与基线一致：每 poc 恰 1 请求（009 基线语义——精确索引无重复执行）
	if n := hits.Load(); n != 8 {
		t.Fatalf("总请求数 %d，期望 8（每 poc 恰 1 请求）", n)
	}
	// 耗时下降：串行基线 8×120ms=960ms；8 并发一轮 ≈120ms+池开销。600ms 阈值
	// 同时远离两侧（排除环境抖动误判，也防"没并发"漏网——串行必超）。
	if cost > 600*time.Millisecond {
		t.Fatalf("耗时 %s，未体现一轮并发（串行基线 ≈960ms）", cost)
	}
	if cost < 120*time.Millisecond {
		t.Fatalf("耗时 %s，疑似未发请求", cost)
	}
	// 验收 2：单目标瞬时并发 ≤8（峰值在途实测）
	if p := peak.Load(); p > 8 {
		t.Fatalf("峰值在途 %d > 8（温和并发上限）", p)
	}
	if p := peak.Load(); p < 2 {
		t.Fatalf("峰值在途 %d，无并发迹象（串行回归）", p)
	}
}

// 边界：名单引用不存在的 poc 名静默跳过（外置 binds 笔误不报错不空转）。
func TestExecuteBoundPocsSkipsUnknown(t *testing.T) {
	lib.Inithttp()
	var hits, peak atomic.Int64
	srv := slowTarget(t, &hits, &peak)
	withAllPocs(t, fakePocs(2))
	executeBoundPocs(srv.URL, []string{"poc-bound-A", "不存在的名字", "poc-bound-B"})
	if n := hits.Load(); n != 2 {
		t.Fatalf("请求数 %d，期望 2（未知名静默跳过）", n)
	}
	// 全部未知 → 零请求零空转
	hits.Store(0)
	executeBoundPocs(srv.URL, []string{"全都不存在"})
	if n := hits.Load(); n != 0 {
		t.Fatalf("全未知名单请求数 %d，期望 0", n)
	}
}

// 大名单并发上限：12 个 poc 命中时 worker 仍 ≤8（峰值断言）。
func TestExecuteBoundPocsWorkerCap(t *testing.T) {
	lib.Inithttp()
	var hits, peak atomic.Int64
	srv := slowTarget(t, &hits, &peak)
	pocs := fakePocs(12)
	withAllPocs(t, pocs)
	names := make([]string, len(pocs))
	for i, p := range pocs {
		names[i] = p.Name
	}
	executeBoundPocs(srv.URL, names)
	if n := hits.Load(); n != 12 {
		t.Fatalf("请求数 %d，期望 12", n)
	}
	if p := peak.Load(); p > 8 {
		t.Fatalf("峰值在途 %d > 8（12 命中名单 worker 仍应钳 8）", p)
	}
}

// 全量路径零回归锚：Execute 走 filterPoc + CheckMultiPoc(PocNum)——本 item 未触碰，
// 此处锚定"显式 -pocname 过滤命中数不变"（验收 5，模糊语义同 009 护栏）。
func TestFilterPocFuzzySemanticsUnchanged(t *testing.T) {
	withAllPocs(t, fakePocs(3))
	// 模糊 Contains："-bound-" 命中全部 3 个
	if got := filterPoc("poc-bound-"); len(got) != 3 {
		t.Fatalf("模糊过滤命中 %d，期望 3（Contains 语义不变）", len(got))
	}
	// 精确名命中 1
	if got := filterPoc("poc-bound-A"); len(got) != 1 {
		t.Fatalf("精确名命中 %d，期望 1", len(got))
	}
	_ = common.PocNum
}

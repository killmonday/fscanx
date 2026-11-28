// fscanx-web 是 fscanx 的本地维护端（开源基础版，独立二进制，扫描器本体不膨胀）：
// 指纹库/POC 库（xray 兼容 YAML）编辑与写回、指纹-POC 绑定管理、指纹/POC 在线调试、
// 弱口令字典管理（按项目隔离）。无登录认证（本地离线工具定位）。
//
// 启动：fscanx-web [-addr 127.0.0.1:7758] [-root <仓库根>]
//   - poc/binds 读写扫描器部署目录（二进制旁 pocs/ 与 binds.yaml，运行时生效零编译）
//   - 内置 POC 可选写回内置源（-root 下 PocScan/pocs/，下次 go build 生效）
//   - 指纹明文与重打包读写仓库根下 mylib/finger/resources（产物供下次 go build）
package main

import (
	"database/sql"
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"

	"github.com/google/cel-go/cel"
)

//go:embed all:static
var staticFS embed.FS

// server 维护端状态：目录定位、binds/产品册/指纹/业务库（字典域）存储与 CEL 环境。
type server struct {
	repoRoot           string   // fscanx 仓库根（指纹明文、pack 目标、出厂产品册内置源）
	pocsDir            string   // 扫描器部署目录的外置 poc 目录（二进制旁 pocs/）
	bindsPath          string   // 旧外置绑定文件（binds.yaml，存量迁移源）
	bindsDBPath        string   // 旧 binds.db 路径（迁移源）
	catalogPath        string   // 外置产品册文件（二进制旁 catalog.yaml，扫描器消费的快照）
	builtInCatalogPath string   // 出厂产品册内置源（-root 下 mylib/finger/resources/catalog.yaml，写回目标）
	db                 *sql.DB  // 产品册外置层主存储（SQLite，二进制旁 catalog.db）
	fingerDB           *sql.DB  // 指纹条目主存储（SQLite，二进制旁 finger.db）
	taskDB             *sql.DB  // 业务库最小子集（SQLite，二进制旁 fscanx.db：projects+dicts，见 taskdb.go）
	celEnv             *cel.Env // 与 poc 求值同源的表达式环境（校验/反解析）
}

func main() {
	addr := flag.String("addr", "127.0.0.1:7758", "web 监听地址")
	root := flag.String("root", ".", "fscanx 仓库根目录（含 mylib/，指纹编辑与重打包用）")
	flag.Parse()

	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "定位二进制目录失败:", err)
		os.Exit(1)
	}
	exeDir := filepath.Dir(exe)
	env, err := newCelEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, "初始化 CEL 环境失败:", err)
		os.Exit(1)
	}
	s := &server{
		repoRoot:           *root,
		pocsDir:            filepath.Join(exeDir, "pocs"),
		bindsPath:          filepath.Join(exeDir, "binds.yaml"),
		bindsDBPath:        filepath.Join(exeDir, "binds.db"),
		catalogPath:        filepath.Join(exeDir, "catalog.yaml"),
		builtInCatalogPath: filepath.Join(*root, "mylib", "finger", "resources", "catalog.yaml"),
		celEnv:             env,
	}
	cdb, err := openCatalogDB(filepath.Join(exeDir, "catalog.db"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "初始化产品册数据库失败:", err)
		os.Exit(1)
	}
	s.db = cdb
	defer cdb.Close()
	// 存量迁移：binds.db / binds.yaml → 产品册 entries，一次性、幂等防护
	if err := migrateLegacyBinds(cdb, s.catalogPath, s.bindsDBPath, s.bindsPath); err != nil {
		fmt.Fprintln(os.Stderr, "存量绑定迁移失败:", err)
		os.Exit(1)
	}

	fdb, err := openFingerDB(filepath.Join(exeDir, "finger.db"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "初始化指纹数据库失败:", err)
		os.Exit(1)
	}
	s.fingerDB = fdb
	defer fdb.Close()

	// 业务库最小子集（projects+dicts）：字典按项目隔离的上下文来源
	tdb, err := openTaskDB(filepath.Join(exeDir, "fscanx.db"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "初始化业务数据库失败:", err)
		os.Exit(1)
	}
	s.taskDB = tdb
	defer tdb.Close()

	static, _ := fs.Sub(staticFS, "static")
	mux := http.NewServeMux()
	mux.Handle("/", http.FileServer(http.FS(static)))
	// go1.20 无方法路由模式，同 path 的方法分发在 handler 内做（requireMethod/pocHandler 等）
	mux.HandleFunc("/api/pocs", s.listPocs)
	mux.HandleFunc("/api/poc", s.pocHandler)
	mux.HandleFunc("/api/validate", s.validateCEL)
	// 产品册 API（三视角；旧 binds_* 端点随绑定页退役，存量数据经 migrateLegacyBinds 迁移）
	mux.HandleFunc("/api/catalog_list", s.catalogList)
	mux.HandleFunc("/api/catalog_add", s.catalogAdd)
	mux.HandleFunc("/api/catalog_edit", s.catalogEdit)
	mux.HandleFunc("/api/catalog_delete", s.catalogDelete)
	mux.HandleFunc("/api/catalog_resolve", s.catalogResolve)
	mux.HandleFunc("/api/finger_list", s.fingerList)
	mux.HandleFunc("/api/finger_add", s.fingerAdd)
	mux.HandleFunc("/api/finger_edit", s.fingerEdit)
	mux.HandleFunc("/api/finger_copy", s.fingerCopy)
	mux.HandleFunc("/api/finger_delete", s.fingerDelete)
	mux.HandleFunc("/api/pack", s.postPack)
	// 弱口令字典 API：内置只读展示 + 自定义字典按项目 CRUD
	mux.HandleFunc("/api/dict_builtin", s.dictBuiltin)
	mux.HandleFunc("/api/dict_list", s.dictList)
	mux.HandleFunc("/api/dict_get", s.dictGet)
	mux.HandleFunc("/api/dict_add", s.dictAdd)
	mux.HandleFunc("/api/dict_edit", s.dictEdit)
	mux.HandleFunc("/api/dict_delete", s.dictDelete)
	// 项目上下文 API（字典按项目隔离的最小支撑：只读列表；默认项目 id=1 启动期种子）
	mux.HandleFunc("/api/project_list", s.projectList)
	// 指纹在线调试 API：URL 实测/粘贴响应双模式，同步外呼不进任务引擎
	mux.HandleFunc("/api/finger_debug", s.fingerDebug)
	// POC 在线调试 API：已加载名单 + 单发执行捕获（独立调试通道，不触全局 client）
	mux.HandleFunc("/api/poc_loaded", s.pocLoaded)
	mux.HandleFunc("/api/poc_debug", s.pocDebug)
	mux.HandleFunc("/api/products", s.listProducts)
	mux.HandleFunc("/api/routes", s.listRoutes)

	fmt.Printf("fscanx-web 维护端（开源基础版）\n  访问:   http://%s/\n  外置目录: %s\n  仓库根: %s\n", *addr, exeDir, *root)
	if err := http.ListenAndServe(*addr, mux); err != nil {
		fmt.Fprintln(os.Stderr, "启动失败:", err)
		os.Exit(1)
	}
}

package common

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fatih/color"
)

var Num int64
var End int64

// Results 带缓冲的结果队列：吸收终端打印/磁盘写的短时毛刺，避免背压直接传导到扫描 worker
var Results = make(chan *string, 256)

// BL-POC-013：原子化——POC 并发命中（CheckMultiPoc worker）多 goroutine 并发调
// LogSuccess/LogError，裸 int64 全局 -race 必报 write/write（fscan 血统既有，回归锚
// TestLogTimeGlobalsConcurrentNoRace 实证）。唯一消费点 LogError 的进度门控语义不变。
var LogSucTime atomic.Int64
var LogErrTime atomic.Int64
var WaitTime int64
var Silent bool
var Nocolor bool
var JsonOutput bool
var LogWG sync.WaitGroup

// ResultSink 可选结构化结果旁路（BL-BRUTE-001 弱口令任务化）：web 进程在弱口令任务
// 执行窗口内注册，每条 LogSuccess 行（格式化后的最终文本）在 Results 发送前同步送达，
// 供任务层解析插件文本结果（16 类插件的成功行格式各异，见 bruterunner.go 解析表）。
// CLI 恒不注册（nil）零行为变化；注册方须自带 recover——sink panic 会中断 LogSuccess
// 的 Results 发送并泄漏 LogWG 计数。窗口外必须置回 nil（避免串扰其他任务类型的输出）。
var ResultSink func(line string)

// MuteOutput 输出管道静音开关（BL-BRUTE-001）：置位时 SaveLog 仅消费并配对 LogWG
// （Done 照常），不打印终端、不写 result.txt——web 进程弱口令窗口内插件输出改走
// ResultSink 结构化旁路，web 终端与部署目录零污染。CLI 恒 false 零变化。
// atomic 读写：SaveLog 常驻协程逐行读与任务窗口写并发（Silent/IsSave 为 bool 全局，
// 直接写会与 SaveLog 读竞争——-race 实证，故新增原子开关而非注入既有全局）。
var MuteOutput atomic.Bool

type JsonText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func init() {
	log.SetOutput(io.Discard)
	LogSucTime.Store(time.Now().Unix())
	go SaveLog()
}

func LogSuccess(formatStr string, a ...any) {
	LogWG.Add(1)
	LogSucTime.Store(time.Now().Unix())
	var line string
	if a != nil {
		line = fmt.Sprintf(formatStr, a...)
	} else {
		line = formatStr
	}
	if ResultSink != nil {
		ResultSink(line)
	}
	Results <- &line
}

func SaveLog() {
	var fl *os.File
	var ferr error

	var colorFlag bool = true
	whiteStyle := color.New(color.FgWhite)
	yeStyleHi := color.New(color.FgHiYellow, color.Bold)
	cyanStyle := color.New(color.FgCyan)
	preTextStyle := color.New(color.FgWhite)
	redStyle := color.New(color.FgRed)

	for result := range Results {
		if MuteOutput.Load() { // 静音窗口：仅消费配对，不打印不落盘（BL-BRUTE-001）
			LogWG.Done()
			continue
		}
		if fl == nil && IsSave {
			fl, ferr = os.OpenFile(Outputfile, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0666)
			if ferr != nil {
				Printf("Create %s error, %v\n", Outputfile, ferr)
			}
		}
		if !Silent {
			withProgress(func() {
				if Nocolor {
					fmt.Println(*result)
				} else {
					if strings.HasPrefix(*result, "[+] InfoScan") {
						color.Green(*result)
					} else if strings.HasPrefix(*result, "[+] Product") || strings.HasPrefix(*result, "[*] JUMP") {
						// fmt.Println(*result)
						// color.Cyan(*result)
						if colorFlag == true {
							//color.HiYellow(*result)
							if strings.HasPrefix(*result, "[+] Product") {
								slice := strings.Split(*result, "\t")
								preTextStyle.Print(slice[0] + "\t" + slice[1] + "\t")
								yeStyleHi.Print(slice[2] + "\t")
								printFpsTail(strings.Join(slice[3:], "\t"), whiteStyle, redStyle)
							} else {
								color.White(*result)
							}

							colorFlag = false
						} else {
							if strings.HasPrefix(*result, "[+] Product") {
								slice := strings.Split(*result, "\t")
								preTextStyle.Print(slice[0] + "\t" + slice[1] + "\t")
								yeStyleHi.Print(slice[2] + "\t")
								printFpsTail(strings.Join(slice[3:], "\t"), cyanStyle, redStyle)
							} else {
								color.Cyan(*result)
							}

							colorFlag = true
						}

					} else if strings.Index(*result, "rdpscan") != -1 {
						color.Yellow(*result)
					} else if strings.HasPrefix(*result, "[+]") {
						color.Red(*result)
					} else {
						fmt.Println(*result)
					}
				}
			})
		}
		if IsSave {
			WriteFile(*result, fl)
		}
		LogWG.Done()
	}
	if fl != nil {
		fl.Close()
	}
}

// printFpsTail 打印 Product 行指纹段（第 4 个 \t 段起）并换行（BL-FOC-006）：
// [* 前缀 token（重点关注产品）用 redStyle，其余 token 与分隔符保持 baseStyle。
// 不含 "[*" 时整段一次 baseStyle.Println，输出与旧渲染逐字节一致（Contains 门控，
// 无 focus 行仅多一次子串扫描，且全部开销在 SaveLog 打印 goroutine，不触扫描 worker）。
func printFpsTail(fps string, baseStyle, redStyle *color.Color) {
	if !strings.Contains(fps, "[*") {
		baseStyle.Println(fps)
		return
	}
	for i, tok := range strings.Split(fps, ", ") {
		if i > 0 {
			baseStyle.Print(", ")
		}
		if strings.HasPrefix(tok, "[*") {
			redStyle.Print(tok)
		} else {
			baseStyle.Print(tok)
		}
	}
	fmt.Fprintln(color.Output)
}

func WriteFile(result string, fl *os.File) {
	defer func() {
		if r := recover(); r != nil {
			Printf("[CRITICAL] WriteFile panic: %v\n", r)
		}
	}()
	if JsonOutput {
		var scantype string
		var text string
		if strings.HasPrefix(result, "[+]") || strings.HasPrefix(result, "[*]") || strings.HasPrefix(result, "[-]") {
			//找到第二个空格的位置
			index := strings.Index(result[4:], " ")
			if index == -1 {
				scantype = "msg"
				text = result[4:]
			} else {
				scantype = result[4 : 4+index]
				text = result[4+index+1:]
			}
		} else {
			scantype = "msg"
			text = result
		}
		jsonText := JsonText{
			Type: scantype,
			Text: text,
		}
		jsonData, err := json.Marshal(jsonText)
		if err != nil {
			Println(err)
			jsonText = JsonText{
				Type: "msg",
				Text: result,
			}
			jsonData, err = json.Marshal(jsonText)
			if err != nil {
				Println(err)
				jsonData = []byte(result)
			}
		}
		jsonData = append(jsonData, []byte(",\n")...)
		_, _ = fl.Write(jsonData)
	} else {
		_, _ = fl.WriteString(result + "\n")
	}
	// 不做每行 fsync（BL-MEM-003）：WriteString 直写进入内核页缓存，write(2) 完成后
	// 进程终止（含 Ctrl+C）不丢已写行，仅断电可能丢尾部；逐行 fsync 的 ms 级成本
	// 会通过 Results 通道背压到所有扫描 worker。不引入 bufio：用户态缓冲进程死即丢。
}

func LogError(errinfo interface{}) {
	if WaitTime == 0 {
		//fmt.Printf("已完成 %v/%v %v \n", End, Num, errinfo)
	} else if (time.Now().Unix()-LogSucTime.Load()) > WaitTime && (time.Now().Unix()-LogErrTime.Load()) > WaitTime {
		//fmt.Printf("已完成 %v/%v %v \n", End, Num, errinfo)
		LogErrTime.Store(time.Now().Unix())
	}
}

func CheckErrs(err error) bool {
	if err == nil {
		return false
	}
	errs := []string{
		"closed by the remote host", "too many connections",
		"i/o timeout", "EOF", "A connection attempt failed",
		"established connection failed", "connection attempt failed",
		"Unable to read", "is not allowed to connect to this",
		"no pg_hba.conf entry",
		"No connection could be made",
		"invalid packet size",
		"bad connection",
	}
	for _, key := range errs {
		if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(key)) {
			return true
		}
	}
	return false
}

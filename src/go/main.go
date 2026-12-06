// mythware-signin —— 极域(Mythware)学生端签到请求发送器
//
// 单文件、静态链接、无运行时依赖。编译：
//
//	SET CGO_ENABLED=0
//	go build -trimpath -ldflags "-s -w" -o mythware-signin.exe .
//
// 协议来源：2026-12-05 在真实教室环境（教师机 192.168.100.108 / 学生机
// 192.168.100.165、192.168.100.198，极域 2.07.0.13488）抓到的实际签到流量，
// 逐字节还原，并做过「构造结果 == 抓包原文」的自校验。
package main

import (
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
	"unicode/utf16"
)

// ----------------------------------------------------------------- 协议常量

const (
	port       = 4705
	hdrLen     = 0x3C // DMOC 头 + cmd + sub
	const4E20  = 0x00004E20
	classCmd   = 0x00000200
	cmdName    = 0x0000001B
	subProbe   = 4 // 查学号
	subReply   = 5 // 教师回：学号不存在
	subSignin  = 6 // 提交学号 + 姓名
	subSession = 7 // 教师下发签到会话参数

	sidField  = 128 // 学号字段字节数
	nameField = 256 // 姓名字段字节数
)

// ------------------------------------------------------------------- 报文构造

// fixedUTF16 把文本编码成定长 UTF-16LE 字段：NUL 结尾，余下补 0，超长截断。
func fixedUTF16(s string, fieldLen int) []byte {
	u := utf16.Encode([]rune(s))
	maxChars := fieldLen/2 - 1
	if len(u) > maxChars {
		u = u[:maxChars]
	}
	buf := make([]byte, fieldLen)
	for i, v := range u {
		binary.LittleEndian.PutUint16(buf[i*2:], v)
	}
	return buf
}

// buildPacket 构造 DMOC/Name 事务报文。
//   sub   = subProbe 或 subSignin
//   local = 本机 IPv4（4 字节）
//   guid  = 16 字节，nil 则随机
func buildPacket(local net.IP, sub uint32, sid, name string, guid []byte) ([]byte, []byte, error) {
	if len(local) != 4 {
		return nil, nil, fmt.Errorf("本机 IPv4 必须是 4 字节，实际 %d", len(local))
	}
	if guid == nil {
		guid = make([]byte, 16)
		if err := fillRandom(guid); err != nil {
			return nil, nil, err
		}
	}
	if len(guid) != 16 {
		return nil, nil, fmt.Errorf("GUID 必须 16 字节")
	}

	var body []byte
	switch sub {
	case subProbe:
		// 实测 202 字节：u32(0) + IP(4) + u32(1) + 学号[128] + tail(2)=00 22
		body = make([]byte, 0, 4+4+4+sidField+2)
		body = appendU32(body, 0)
		body = append(body, local...)
		body = appendU32(body, 1)
		body = append(body, fixedUTF16(sid, sidField)...)
		body = append(body, 0x00, 0x22)
	case subSignin:
		// 实测 450 字节：IP(4) + 学号[128] + 姓名[256] + tail(2)=00 70
		body = make([]byte, 0, 4+sidField+nameField+2)
		body = append(body, local...)
		body = append(body, fixedUTF16(sid, sidField)...)
		body = append(body, fixedUTF16(name, nameField)...)
		body = append(body, 0x00, 0x70)
	default:
		return nil, nil, fmt.Errorf("未实测过的子命令 %d，拒绝凭猜测构造", sub)
	}

	total := hdrLen + len(body)
	pkt := make([]byte, 0, total)
	pkt = append(pkt, 'D', 'M', 'O', 'C')
	pkt = appendU32(pkt, 0x00010000)                 // 版本
	pkt = appendU32(pkt, uint32(total-0x1C))         // 长度1
	pkt = append(pkt, guid...)                       // GUID
	pkt = appendU32(pkt, const4E20)                  // 固定 20000
	pkt = append(pkt, local...)                      // 本机 IP（应用层自填）
	pkt = appendU32(pkt, uint32(total-0x29))         // 长度2
	pkt = appendU32(pkt, uint32(total-0x29))         // 长度2（重复）
	pkt = appendU32(pkt, classCmd)                   // 消息类：命令事务
	pkt = appendU32(pkt, 0)                          // 保留
	pkt = appendU32(pkt, cmdName)                    // 命令字：Name/身份事务
	pkt = appendU32(pkt, sub)                        // 子命令
	pkt = append(pkt, body...)

	if len(pkt) != total {
		return nil, nil, fmt.Errorf("内部错误：实际 %d 字节，预期 %d", len(pkt), total)
	}
	return pkt, guid, nil
}

func appendU32(b []byte, v uint32) []byte {
	var t [4]byte
	binary.LittleEndian.PutUint32(t[:], v)
	return append(b, t[:]...)
}

// ---------------------------------------------------------------- 报文解析

type packet struct {
	raw   []byte
	guid  []byte
	srcIP net.IP
	field uint32 // +0x2C
	cmd   uint32 // +0x34
	sub   uint32 // +0x38
	body  []byte
}

func parsePacket(b []byte) (*packet, bool) {
	if len(b) < hdrLen || string(b[:4]) != "DMOC" {
		return nil, false
	}
	return &packet{
		raw:   b,
		guid:  b[0x0C:0x1C],
		srcIP: net.IP(b[0x20:0x24]),
		field: binary.LittleEndian.Uint32(b[0x2C:]),
		cmd:   binary.LittleEndian.Uint32(b[0x34:]),
		sub:   binary.LittleEndian.Uint32(b[0x38:]),
		body:  b[hdrLen:],
	}, true
}

// ---------------------------------------------------------------- 网络

// localIPTowards 取到目标方向的本机出口 IP。
func localIPTowards(target string) (net.IP, error) {
	c, err := net.Dial("udp4", net.JoinHostPort(target, fmt.Sprint(port)))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	ip := c.LocalAddr().(*net.UDPAddr).IP.To4()
	if ip == nil {
		return nil, fmt.Errorf("本机出口不是 IPv4")
	}
	return ip, nil
}

// ------------------------------------------------------------------ 主流程

type options struct {
	teacher  string
	sid      string
	name     string
	mode     string
	repeat   int
	wait     time.Duration
	localIP  string
	dumpPath string
	fixedGUID string
	quiet    bool
}

func main() {
	var o options
	flag.StringVar(&o.teacher, "teacher", "", "教师机 IP（必填）")
	flag.StringVar(&o.sid, "sid", "", "学号（必填）")
	flag.StringVar(&o.name, "name", "", "姓名；mode=signin 时必填")
	flag.StringVar(&o.mode, "mode", "signin", "probe=只查学号 | signin=提交学号+姓名（默认）")
	flag.IntVar(&o.repeat, "repeat", 4, "同一报文重复发送份数（原程序发 4 份）")
	flag.StringVar(&o.localIP, "local-ip", "", "覆盖本机出口 IP（默认自动探测）")
	flag.StringVar(&o.dumpPath, "dump", "", "只把构造出的报文写成 hex 文件后退出（不发送）")
	flag.StringVar(&o.fixedGUID, "guid", "", "自校验用：固定 GUID（32 位 hex）")
	flag.BoolVar(&o.quiet, "quiet", false, "只输出结果")
	waitStr := flag.String("wait", "3", "等待回执时长，可写 3（秒）或 3s / 500ms")
	flag.Usage = usage
	flag.Parse()

	// 允许省略单位：纯数字按秒处理
	d, err := parseWait(*waitStr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误：-wait %q 无法解析（可写 3、3s、500ms）：%v\n", *waitStr, err)
		os.Exit(1)
	}
	o.wait = d

	if err := run(&o); err != nil {
		fmt.Fprintf(os.Stderr, "错误：%v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `mythware-signin —— 极域学生端签到请求发送器

协议还原自极域 2.07.0.13488 实测流量（UDP 4705 / DMOC 命令字 0x1B）。

用法：
  mythware-signin -teacher 192.168.100.108 -sid 2025001 -name 张三
  mythware-signin -teacher 192.168.100.108 -sid 2025001 -mode probe
  mythware-signin -teacher 192.168.100.108 -sid 2025001 -name 张三 -repeat 8

参数：
`)
	flag.PrintDefaults()
}

func run(o *options) error {
	if o.teacher == "" || o.sid == "" {
		flag.Usage()
		return fmt.Errorf("-teacher 和 -sid 是必填项")
	}

	var sub uint32
	switch strings.ToLower(o.mode) {
	case "probe":
		sub = subProbe
	case "signin":
		sub = subSignin
		if o.name == "" {
			return fmt.Errorf("mode=signin 时 -name 必填（学号不在名单里需用姓名做访客签到）")
		}
	default:
		return fmt.Errorf("未知 mode %q，只支持 probe / signin", o.mode)
	}

	// 本机出口 IP
	var local net.IP
	if o.localIP != "" {
		local = net.ParseIP(o.localIP).To4()
		if local == nil {
			return fmt.Errorf("-local-ip %q 不是合法 IPv4", o.localIP)
		}
	} else {
		var err error
		local, err = localIPTowards(o.teacher)
		if err != nil {
			return fmt.Errorf("探测本机出口 IP 失败：%w", err)
		}
	}

	// 固定 GUID（自校验用）
	var guid []byte
	if o.fixedGUID != "" {
		g, err := hex.DecodeString(strings.ReplaceAll(o.fixedGUID, "-", ""))
		if err != nil || len(g) != 16 {
			return fmt.Errorf("-guid 必须是 32 位十六进制")
		}
		guid = g
	}

	pkt, g, err := buildPacket(local, sub, o.sid, o.name, guid)
	if err != nil {
		return err
	}

	// dump 模式：只写文件不发送
	if o.dumpPath != "" {
		if err := os.WriteFile(o.dumpPath, []byte(hex.EncodeToString(pkt)), 0o644); err != nil {
			return err
		}
		infof(o, "已写出 %d 字节 -> %s", len(pkt), o.dumpPath)
		return nil
	}

	infof(o, "本机出口 IP = %s，目标教师机 = %s:%d", local, o.teacher, port)
	infof(o, "[%s] 报文 %d 字节  GUID=%s", o.mode, len(pkt), hex.EncodeToString(g))

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return fmt.Errorf("创建 UDP socket 失败：%w", err)
	}
	defer conn.Close()

	dst, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(o.teacher, fmt.Sprint(port)))
	if err != nil {
		return fmt.Errorf("解析教师机地址失败：%w", err)
	}

	// 原程序对同一事务连发 4 份同 GUID 副本；照做以提高弱网到达率。
	n := o.repeat
	if n < 1 {
		n = 1
	}
	for i := 0; i < n; i++ {
		if _, err := conn.WriteToUDP(pkt, dst); err != nil {
			return fmt.Errorf("发送失败：%w", err)
		}
		if i < n-1 {
			time.Sleep(40 * time.Millisecond)
		}
	}
	infof(o, "[send] 已发送 %d 份，等待回执...", n)

	// 等回执。注意：教师的 TRMC 回执与 sub=5/sub=7 下发都发给学生在极域里
	// 注册的那个端口（StudentMain 持有），不是本报文的外层源端口。所以从临时
	// 端口发时收不到回执是正常的，不代表签到失败。
	if err := conn.SetReadDeadline(time.Now().Add(o.wait)); err != nil {
		return err
	}
	buf := make([]byte, 65535)
	for {
		nn, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				fmt.Println("结果：发送成功，但未收到教师回执（教师未开启签到 / 网络不通 / 回执发往 StudentMain 端口，属正常）")
				return nil
			}
			return fmt.Errorf("接收失败：%w", err)
		}
		data := buf[:nn]

		// TRMC 回执：32 字节，GUID 与本包一致
		if nn >= 0x1C && string(data[:4]) == "TRMC" && bytesEqual(data[0x0C:0x1C], g) {
			infof(o, "[recv] TRMC 回执 from %s", from.IP)
			fmt.Println("结果：教师已确认")
			return nil
		}

		// 教师下发的 DMOC
		if p, ok := parsePacket(data); ok && p.cmd == cmdName {
			infof(o, "[recv] 教师下发 DMOC sub=%d len=%d", p.sub, nn)
			if sub == subProbe && p.sub == subReply {
				fmt.Println("结果：教师回「学号不在名单中」—— 请带 -name 用 signin 模式（访客签到）")
				return nil
			}
		}
	}
}

func infof(o *options, f string, a ...any) {
	if o.quiet {
		return
	}
	fmt.Printf(f+"\n", a...)
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

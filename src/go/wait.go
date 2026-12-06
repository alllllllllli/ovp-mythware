// -wait 参数的宽松解析：允许 "3" / "3.5" 这种纯数字（按秒），也允许 Go 标准
// duration 写法（"3s"、"500ms"、"1m"）。
package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

func parseWait(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 3 * time.Second, nil
	}
	// 纯数字（可含小数点）→ 秒
	if v, err := strconv.ParseFloat(s, 64); err == nil {
		if v < 0 {
			return 0, fmt.Errorf("不能为负数")
		}
		return time.Duration(v * float64(time.Second)), nil
	}
	// 否则按 Go duration 解析
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d < 0 {
		return 0, fmt.Errorf("不能为负数")
	}
	return d, nil
}

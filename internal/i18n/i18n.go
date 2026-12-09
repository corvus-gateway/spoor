// Package i18n holds the user-facing strings of spoor's own interface
// (headings, summaries, prompts). Finding texts written by checks are
// English for now.
package i18n

import (
	"fmt"
	"os"
	"strings"
)

// Lang is a supported language code.
type Lang string

const (
	EN Lang = "en"
	KO Lang = "ko"
)

// Detect picks a language from an explicit choice, then SPOOR_LANG,
// LC_ALL, LC_MESSAGES, LANG. Anything not Korean is English.
func Detect(explicit string) Lang {
	for _, v := range []string{explicit, os.Getenv("SPOOR_LANG"), os.Getenv("LC_ALL"), os.Getenv("LC_MESSAGES"), os.Getenv("LANG")} {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" || v == "c" || v == "posix" {
			continue
		}
		if strings.HasPrefix(v, "ko") {
			return KO
		}
		return EN
	}
	return EN
}

var ko = map[string]string{
	"malicious":       "알려진 악성",
	"suspicious":      "의심",
	"review":          "확인 필요",
	"info":            "정보",
	"accepted":        "승인됨",
	"why":             "이유",
	"check":           "확인",
	"normal":          "정상인 경우",
	"scanned":         "점검",
	"checks":          "검사",
	"in":              "소요",
	"host":            "호스트",
	"packages":        "패키지 DB",
	"offline":         "오프라인",
	"none found":      "알려진 침입 흔적을 찾지 못했습니다.",
	"not clean":       "찾지 못했다는 것이 깨끗하다는 뜻은 아닙니다. 커널까지 장악된 경우 서버 안에서 도는 도구는 속을 수 있습니다(--root로 떼어 낸 디스크를 점검하세요).",
	"hidden info":     "정보 항목 %d개는 숨겼습니다 (--all로 표시)",
	"hidden accepted": "승인한 항목 %d개는 숨겼습니다",
	"next accept":     "정상인 항목은 `sudo spoor accept <ID>`로 승인하면 다음부터 표시하지 않습니다.",
	"skipped":         "건너뜀",
	"errors":          "실패한 검사",
	"warnings":        "주의",
	"run as root":     "root 권한 없이 실행했습니다. 읽지 못한 파일이 많아 결과가 불완전합니다. sudo로 다시 실행하세요.",
	"summary":         "요약",
	"found":           "발견",
}

// T translates key for lang; English keys are their own text unless listed
// in en.
func T(l Lang, key string, args ...any) string {
	s := key
	if l == KO {
		if v, ok := ko[key]; ok {
			s = v
		} else if v, ok := en[key]; ok {
			s = v
		}
	} else if v, ok := en[key]; ok {
		s = v
	}
	if len(args) > 0 {
		return fmt.Sprintf(s, args...)
	}
	return s
}

var en = map[string]string{
	"malicious":       "Known malicious",
	"suspicious":      "Suspicious",
	"review":          "Needs review",
	"info":            "Info",
	"accepted":        "Accepted",
	"why":             "why",
	"check":           "check",
	"normal":          "normal if",
	"packages":        "packages",
	"none found":      "No known intrusion traces were found.",
	"not clean":       "Not finding traces does not prove the server is clean. If the kernel itself is compromised, any tool running on the server can be fooled (scan a detached disk with --root).",
	"hidden info":     "%d info items hidden (--all to show)",
	"hidden accepted": "%d accepted items hidden",
	"next accept":     "Accept items you have checked and found normal with `sudo spoor accept <ID>`; they are hidden from then on.",
	"skipped":         "skipped",
	"errors":          "checks that failed",
	"warnings":        "warnings",
	"run as root":     "Running without root: many files could not be read and results are incomplete. Run again with sudo.",
}

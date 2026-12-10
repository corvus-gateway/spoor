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
	"malicious":            "알려진 악성",
	"suspicious":           "의심",
	"review":               "확인 필요",
	"info":                 "정보",
	"accepted":             "승인됨",
	"why":                  "이유",
	"check":                "확인",
	"normal":               "정상인 경우",
	"scanned":              "점검",
	"checks":               "검사",
	"in":                   "소요",
	"host":                 "호스트",
	"packages":             "패키지 DB",
	"offline":              "오프라인",
	"not clean":            "찾지 못했다고 깨끗하다는 뜻은 아닙니다. 커널까지 장악되면 서버 안에서 도는 도구는 속을 수 있습니다.",
	"hidden accepted":      "승인한 항목 %d건은 숨겼습니다 (--no-baseline으로 표시)",
	"verdict none":         "알려진 악성코드나 의심 흔적은 없습니다.",
	"verdict review":       "알려진 악성코드나 의심 흔적은 없습니다. 확인 필요 항목 %d건을 살펴보세요.",
	"verdict review 1":     "알려진 악성코드나 의심 흔적은 없습니다. 확인 필요 항목 1건을 살펴보세요.",
	"verdict suspicious":   "의심 흔적 %d건을 찾았습니다. 원인을 확인하기 전에는 이 서버를 믿지 마세요.",
	"verdict suspicious 1": "의심 흔적 1건을 찾았습니다. 원인을 확인하기 전에는 이 서버를 믿지 마세요.",
	"verdict malicious":    "알려진 악성코드 %d건을 찾았습니다. 서버가 침해당했다고 보고 네트워크에서 격리한 뒤 도움을 받으세요.",
	"failed 1":             "검사 1개가 실패해 결과가 불완전합니다 (위의 실패한 검사 참고).",
	"failed n":             "검사 %d개가 실패해 결과가 불완전합니다 (위의 실패한 검사 참고).",
	"next steps":           "다음 할 일",
	"hint accept":          "정상으로 확인한 항목을 승인해 다음부터 숨기기",
	"hint all":             "숨긴 정보 항목 %d건도 보기",
	"hint sudo":            "root 권한으로 빠짐없이 다시 점검",
	"hint root":            "깨끗한 다른 서버에서 이 디스크를 점검",
	"skipped":              "건너뜀",
	"errors":               "실패한 검사",
	"warnings":             "주의",
	"run as root":          "root 권한 없이 실행했습니다. 읽지 못한 파일이 많아 결과가 불완전합니다. sudo로 다시 실행하세요.",
	"summary":              "요약",
	"found":                "발견",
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
	"malicious":            "Known malicious",
	"suspicious":           "Suspicious",
	"review":               "Needs review",
	"info":                 "Info",
	"accepted":             "Accepted",
	"why":                  "why",
	"check":                "check",
	"normal":               "normal if",
	"packages":             "packages",
	"not clean":            "Not finding traces does not prove the server is clean: if the kernel itself is compromised, any tool running on the server can be fooled.",
	"hidden accepted":      "%d accepted items hidden (--no-baseline to show)",
	"summary":              "Summary",
	"verdict none":         "No known malware or suspicious traces found.",
	"verdict review":       "No known malware or suspicious traces found; %d items need review.",
	"verdict review 1":     "No known malware or suspicious traces found; 1 item needs review.",
	"verdict suspicious":   "%d suspicious traces found — investigate before trusting this server.",
	"verdict suspicious 1": "1 suspicious trace found — investigate before trusting this server.",
	"verdict malicious":    "Known malware found (%d) — treat this server as compromised: isolate it and get help.",
	"failed 1":             "1 check failed, so the result is incomplete (see checks that failed above).",
	"failed n":             "%d checks failed, so the result is incomplete (see checks that failed above).",
	"next steps":           "Next steps",
	"hint accept":          "hide items you checked and found normal",
	"hint all":             "also show the hidden info items (%d)",
	"hint sudo":            "run as root for complete results",
	"hint root":            "scan its disk from a clean machine",
	"skipped":              "skipped",
	"errors":               "checks that failed",
	"warnings":             "warnings",
	"run as root":          "Running without root: many files could not be read and results are incomplete. Run again with sudo.",
}

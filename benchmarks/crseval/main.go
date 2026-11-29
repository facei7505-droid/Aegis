// crseval: run requests (JSON lines on stdin) through Coraza + OWASP CRS and print one verdict per line.
package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

type request struct {
	Method  string            `json:"method"`
	URI     string            `json:"uri"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"` // base64
}

type verdict struct {
	Blocked bool  `json:"blocked"`
	Rules   []int `json:"rules"` // CRS detection rules that matched (paranoia bookkeeping rules left out)
}

func main() {
	pl := "1"
	if len(os.Args) > 1 {
		pl = os.Args[1]
	}
	directives := fmt.Sprintf(`
Include @coraza.conf-recommended
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess Off
Include @crs-setup.conf.example
SecAction "id:900000,phase:1,pass,nolog,t:none,setvar:tx.blocking_paranoia_level=%s"
SecAction "id:900001,phase:1,pass,nolog,t:none,setvar:tx.detection_paranoia_level=%s"
Include @owasp_crs/*.conf
`, pl, pl)
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives).WithRootFS(coreruleset.FS))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 0, 1<<20), 32<<20)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	enc := json.NewEncoder(out)
	for in.Scan() {
		var r request
		if err := json.Unmarshal(in.Bytes(), &r); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		tx := waf.NewTransaction()
		tx.ProcessConnection("203.0.113.9", 40000, "127.0.0.1", 80)
		tx.ProcessURI(r.URI, r.Method, "HTTP/1.1")
		for k, v := range r.Headers {
			tx.AddRequestHeader(k, v)
		}
		if _, ok := r.Headers["Host"]; !ok {
			tx.AddRequestHeader("Host", "shop.kz")
		}
		it := tx.ProcessRequestHeaders()
		if it == nil && r.Body != "" {
			body, _ := base64.StdEncoding.DecodeString(r.Body)
			if _, _, err := tx.WriteRequestBody(body); err == nil {
				it, _ = tx.ProcessRequestBody()
			}
		} else if it == nil {
			it, _ = tx.ProcessRequestBody()
		}
		v := verdict{Blocked: it != nil}
		for _, m := range tx.MatchedRules() {
			id := m.Rule().ID()
			if id < 910000 || id >= 949000 || id%1000 < 100 || m.Rule().Severity() == types.RuleSeverityNotice {
				continue
			}
			v.Rules = append(v.Rules, id)
		}
		tx.ProcessLogging()
		tx.Close()
		enc.Encode(v)
	}
}

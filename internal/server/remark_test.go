package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"codearts2api/internal/auth"
	"codearts2api/internal/pool"
	"codearts2api/internal/upstream"
)

// newRemarkTestHandler 构造带单个账号 u1 的 handler 与 state 文件路径（假凭证，不读真实 auths/）。
func newRemarkTestHandler(t *testing.T) (*Handler, string) {
	t.Helper()
	a := auth.New("u1", "user-one", "domain", "token", "ak", "sk",
		time.Now().Add(2*time.Hour).Format(time.RFC3339), "", "")
	state := filepath.Join(t.TempDir(), "state.json")
	p, err := pool.New([]*auth.Auth{a}, pool.Config{}, state)
	if err != nil {
		t.Fatal(err)
	}
	return NewHandler(Config{Pool: p, APIKey: "test-key"}), state
}

func postRemark(h *Handler, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/admin/api/accounts/remark", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-key")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// 概览里账号条目应携带 remark 字段（只此一个入口给前端）。
func remarkFromOverview(h *Handler) string {
	req := httptest.NewRequest(http.MethodGet, "/admin/api/overview", nil)
	req.Header.Set("Authorization", "Bearer test-key")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var resp struct {
		Accounts []struct {
			UID    string `json:"uid"`
			Remark string `json:"remark"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		return ""
	}
	for _, a := range resp.Accounts {
		if a.UID == "u1" {
			return a.Remark
		}
	}
	return ""
}

// ① 新增备注能持久化：写入后重建池（模拟重启）重新加载，备注还在。
func TestRemarkPersistsAcrossReload(t *testing.T) {
	h, state := newRemarkTestHandler(t)
	if rec := postRemark(h, `{"uid":"u1","remark":"13800001234"}`); rec.Code != http.StatusOK {
		t.Fatalf("set remark: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 重新加载磁盘 state（同进程内重建池等价于重启后的加载路径）。
	a2 := auth.New("u1", "user-one", "domain", "token", "ak", "sk",
		time.Now().Add(2*time.Hour).Format(time.RFC3339), "", "")
	p2, err := pool.New([]*auth.Auth{a2}, pool.Config{}, state)
	if err != nil {
		t.Fatal(err)
	}
	h2 := NewHandler(Config{Pool: p2, APIKey: "test-key"})
	if got := remarkFromOverview(h2); got != "13800001234" {
		t.Fatalf("remark not persisted after reload: %q", got)
	}
}

// ② 编辑已有备注能覆盖，清空写空串合法。
func TestRemarkOverwriteAndClear(t *testing.T) {
	h, _ := newRemarkTestHandler(t)
	postRemark(h, `{"uid":"u1","remark":"first"}`)
	if rec := postRemark(h, `{"uid":"u1","remark":"second"}`); rec.Code != http.StatusOK {
		t.Fatalf("overwrite: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := remarkFromOverview(h); got != "second" {
		t.Fatalf("remark not overwritten: %q", got)
	}
	if rec := postRemark(h, `{"uid":"u1","remark":""}`); rec.Code != http.StatusOK {
		t.Fatalf("clear: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := remarkFromOverview(h); got != "" {
		t.Fatalf("remark not cleared: %q", got)
	}
}

// ③ 边界：超长拒绝、特殊字符原样保留（不做 HTML 转义，转义在前端）。
func TestRemarkBoundaries(t *testing.T) {
	h, _ := newRemarkTestHandler(t)
	// 64 字符以内通过。
	long := strings.Repeat("x", 64)
	if rec := postRemark(h, `{"uid":"u1","remark":"`+long+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("64-char remark should pass: status=%d body=%s", rec.Code, rec.Body.String())
	}
	// 超过 64 拒绝。
	tooLong := strings.Repeat("x", 65)
	if rec := postRemark(h, `{"uid":"u1","remark":"`+tooLong+`"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("65-char remark should be rejected: status=%d body=%s", rec.Code, rec.Body.String())
	}
	// 特殊字符（XSS 载荷）原样保存，前端负责转义；后端不丢内容。
	if rec := postRemark(h, `{"uid":"u1","remark":"<b>138</b>&amp;"}`); rec.Code != http.StatusOK {
		t.Fatalf("special chars: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := remarkFromOverview(h); got != "<b>138</b>&amp;" {
		t.Fatalf("special chars changed: %q", got)
	}
	// 超长多字节（64 字符指 rune 数，不是字节数）。
	cn := strings.Repeat("号", 64)
	if rec := postRemark(h, `{"uid":"u1","remark":"`+cn+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("64-rune CJK remark should pass: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// ④ 不存在的账号返回 404，不是 500。
func TestRemarkUnknownAccount404(t *testing.T) {
	h, _ := newRemarkTestHandler(t)
	if rec := postRemark(h, `{"uid":"nope","remark":"x"}`); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown account: status=%d body=%s", rec.Code, rec.Body.String())
	}
	// 缺 uid 返回 400。
	if rec := postRemark(h, `{"remark":"x"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing uid: status=%d body=%s", rec.Code, rec.Body.String())
	}
	// 坏 JSON 返回 400。
	if rec := postRemark(h, `not json`); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad json: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// ⑤ 备注不能泄露到对外接口：/v1/models 与 /status 里搜不到备注内容。
func TestRemarkNotLeakedToPublicEndpoints(t *testing.T) {
	h, _ := newRemarkTestHandler(t)
	postRemark(h, `{"uid":"u1","remark":"SECRET-PHONE-138"}`)
	// 预置账号模型目录：fetchDynamicModels 就不需要打真实上游。
	upstream.SetAccountModels("u1", []upstream.ModelInfo{{ID: "GLM-5.2"}})

	for _, path := range []string{"/v1/models", "/status"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer test-key")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status=%d", path, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "SECRET-PHONE-138") {
			t.Fatalf("%s leaked remark content", path)
		}
	}
}

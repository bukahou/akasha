package mcpapp

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/bukahou/akasha/pkg/idp/mcpaccess"
)

// 两种权限。
const (
	scopeRead  = "read"
	scopeWrite = "write"
)

const (
	toolListNotes = "list_notes"
	toolAddNote   = "add_note"
)

// toolScopes 每个工具要哪几种权限, 只写在这里: Protect 按它挡, 工具动手之前按它再查。
var toolScopes = map[string][]string{
	toolListNotes: {scopeRead},
	toolAddNote:   {scopeRead, scopeWrite},
}

// scopesFor 这次调用要哪几种权限。不是调工具的 (连接、列出工具等) 与不认识的工具只要读: 不认识的工具由开发包回「没有这个工具」。
func scopesFor(call mcpaccess.Call) []string {
	if scopes, known := toolScopes[call.Name]; known && call.Method == "tools/call" {
		return scopes
	}
	return []string{scopeRead}
}

var (
	errNotPermitted = errors.New("没有这个权限")
	errEmptyNote    = errors.New("便签是空的")
	errLongNote     = errors.New("便签太长")
	// errTryLater 存储出错等: 原因只进日志, 不告诉程序
	errTryLater = errors.New("这会儿做不了, 稍后再试")
)

const maxNoteBytes = 4096

type listNotesInput struct{}

type listNotesOutput struct {
	Notes []string `json:"notes" jsonschema:"最近的便签, 新的在前"`
}

type addNoteInput struct {
	Text string `json:"text" jsonschema:"便签的内容"`
}

type addNoteOutput struct {
	Saved bool `json:"saved"`
}

// MCPServer MCP 服务 (还没有包上 Protect)。
//
// 无会话 (Stateless): 每个请求单独处理, 工具拿到的 ctx 就是这次请求的, CallerFrom 得到的才是这一次的账号与权限。
func (a *App) MCPServer() http.Handler {
	server := mcp.NewServer(&mcp.Implementation{Name: "example-notes", Version: "v0.0.1"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: toolListNotes, Description: "列出我的便签", Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, a.listNotes)
	mcp.AddTool(server, &mcp.Tool{Name: toolAddNote, Description: "写一条新的便签"}, a.addNote)
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
}

// permitted 是谁在调, 有没有这个工具要的权限。
func permitted(ctx context.Context, tool string) (*mcpaccess.Caller, error) {
	caller := mcpaccess.CallerFrom(ctx)
	for _, scope := range toolScopes[tool] {
		if !caller.HasScope(scope) {
			return nil, errNotPermitted
		}
	}
	return caller, nil
}

func (a *App) listNotes(ctx context.Context, _ *mcp.CallToolRequest, _ listNotesInput) (*mcp.CallToolResult, listNotesOutput, error) {
	caller, err := permitted(ctx, toolListNotes)
	if err != nil {
		return nil, listNotesOutput{}, err
	}
	notes, err := a.notes.latest(ctx, caller.UserID)
	if err != nil {
		a.logger.ErrorContext(ctx, "工具出错", "tool", toolListNotes, "err", err)
		return nil, listNotesOutput{}, errTryLater
	}
	return nil, listNotesOutput{Notes: notes}, nil
}

func (a *App) addNote(ctx context.Context, _ *mcp.CallToolRequest, in addNoteInput) (*mcp.CallToolResult, addNoteOutput, error) {
	caller, err := permitted(ctx, toolAddNote)
	if err != nil {
		return nil, addNoteOutput{}, err
	}
	text := strings.TrimSpace(in.Text)
	switch {
	case text == "":
		return nil, addNoteOutput{}, errEmptyNote
	case len(text) > maxNoteBytes:
		return nil, addNoteOutput{}, errLongNote
	}
	if err := a.notes.add(ctx, caller.UserID, text); err != nil {
		a.logger.ErrorContext(ctx, "工具出错", "tool", toolAddNote, "err", err)
		return nil, addNoteOutput{}, errTryLater
	}
	return nil, addNoteOutput{Saved: true}, nil
}

package sysagent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/model"
)

// ollamaInfo is what one probe of the endpoint found.
type ollamaInfo struct {
	Reachable    bool
	Version      string
	Models       []string
	Sizes        map[string]int64
	Capabilities map[string][]string
	OpenAICompat bool
	Err          string
}

// probeTimeout bounds one probe: the console waits on it.
const probeTimeout = 1500 * time.Millisecond

var (
	sysNotChatTokens = []string{"embed", "ocr", "rerank", "whisper", "tts", "music", "tokenizer", "encoder", "decoder", "aligner", "spkr"}
	sysHexIDRE       = regexp.MustCompile(`^[0-9a-f]{10,}$`)
	sysParamSizeRE   = regexp.MustCompile(`(?i)(?:^|[^0-9a-z])(\d+(?:\.\d+)?)b(?:[^0-9a-z]|$)`)
)

func isChatModelName(name string) bool {
	lower := strings.ToLower(name)
	return !sysHexIDRE.MatchString(lower) && !slices.ContainsFunc(sysNotChatTokens, func(tok string) bool { return strings.Contains(lower, tok) })
}

func estimateModelBytes(name string) int64 {
	m := sysParamSizeRE.FindStringSubmatch(name)
	if len(m) < 2 {
		return 0
	}
	var billions float64
	if _, err := fmt.Sscanf(m[1], "%f", &billions); err != nil || billions <= 0 {
		return 0
	}
	lower := strings.ToLower(name)
	bytesPerBillion := 650_000_000.0
	switch {
	case strings.Contains(lower, "fp16") || strings.Contains(lower, "bf16") || strings.Contains(lower, "f16"):
		bytesPerBillion = 2_100_000_000.0
	case strings.Contains(lower, "8bit") || strings.Contains(lower, "q8") || strings.Contains(lower, "fp8"):
		bytesPerBillion = 1_150_000_000.0
	}
	return int64(billions * bytesPerBillion)
}

// probe asks Ollama (/api/tags) for its version and pulled models, falling back
// to OpenAI-compatible GET /v1/models (MLX, LM Studio, llama.cpp).
func probe(ctx context.Context, client *http.Client, endpoint string) ollamaInfo {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var tags struct {
		Models []struct {
			Name         string   `json:"name"`
			Size         int64    `json:"size"`
			Capabilities []string `json:"capabilities"`
		} `json:"models"`
	}
	if err := getJSON(ctx, client, endpoint+"/api/tags", &tags); err == nil {
		info := ollamaInfo{
			Reachable:    true,
			Models:       []string{},
			Sizes:        map[string]int64{},
			Capabilities: map[string][]string{},
		}
		for _, m := range tags.Models {
			if m.Name == "" {
				continue
			}
			info.Models = append(info.Models, m.Name)
			info.Capabilities[m.Name] = m.Capabilities
			if m.Size > 0 {
				info.Sizes[m.Name] = m.Size
			}
		}
		sort.Strings(info.Models)
		var v struct {
			Version string `json:"version"`
		}
		if getJSON(ctx, client, endpoint+"/api/version", &v) == nil {
			info.Version = v.Version
		}
		return info
	} else {
		var list struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err2 := getJSON(ctx, client, endpoint+"/v1/models", &list); err2 == nil {
			info := ollamaInfo{
				Reachable:    true,
				Models:       []string{},
				Sizes:        map[string]int64{},
				Capabilities: map[string][]string{},
				OpenAICompat: true,
			}
			for _, m := range list.Data {
				if m.ID != "" && isChatModelName(m.ID) {
					info.Models = append(info.Models, m.ID)
				}
			}
			sort.Strings(info.Models)
			return info
		}
		return ollamaInfo{Err: err.Error()}
	}
}

func getJSON(ctx context.Context, client *http.Client, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", url, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// hasModel reports whether name is pulled; "qwen3" matches "qwen3:latest".
func (o ollamaInfo) hasModel(name string) bool {
	for _, m := range o.Models {
		if m == name || m == name+":latest" {
			return true
		}
	}
	return false
}

// Older Ollama versions omit capabilities. Preserve compatibility there,
// but never auto-select (or dispatch) a model explicitly marked embedding-only.
func (o ollamaInfo) supportsChat(name string) bool {
	capabilities, ok := o.Capabilities[name]
	if !ok {
		capabilities, ok = o.Capabilities[name+":latest"]
	}
	if !ok || len(capabilities) == 0 {
		return true
	}
	for _, capability := range capabilities {
		if capability == "completion" {
			return true
		}
	}
	return false
}

// Preserve ordinary chat for models explicitly lacking tool capability.
// Older servers omit capabilities; let their compatible endpoint decide.
func (o ollamaInfo) supportsTools(name string) bool {
	capabilities, ok := o.Capabilities[name]
	if !ok {
		capabilities, ok = o.Capabilities[name+":latest"]
	}
	if !ok || len(capabilities) == 0 {
		return true
	}
	for _, capability := range capabilities {
		if capability == "tools" {
			return true
		}
	}
	return false
}

// versionAtLeast compares dotted release numbers; an unknown version
// passes (the harness reports its own error).
func versionAtLeast(have, want string) bool {
	if have == "" || want == "" {
		return true
	}
	h, w := versionParts(have), versionParts(want)
	for i := 0; i < 3; i++ {
		if h[i] != w[i] {
			return h[i] > w[i]
		}
	}
	return true
}

var versionRE = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?`)

func versionParts(v string) [3]int {
	var out [3]int
	m := versionRE.FindStringSubmatch(strings.TrimSpace(v))
	for i := 1; m != nil && i < len(m); i++ {
		out[i-1], _ = strconv.Atoi(m[i])
	}
	return out
}

// chatMessage is one OpenAI-compatible chat message.
type chatMessage struct {
	Role       string         `json:"role"`
	Content    string         `json:"content"`
	ToolCalls  []chatToolCall `json:"tool_calls,omitempty"`
	ToolCallID string         `json:"tool_call_id,omitempty"`
}

// chatTimeout bounds one reply: a local model may load cold and think.
const chatTimeout = 5 * time.Minute

// chatMaxTokens bounds one reply.
const chatMaxTokens = 3072

var thinkRE = regexp.MustCompile(`(?s)<think>.*?</think>`)

// chat sends msgs to the local OpenAI-compatible endpoint and returns the
// answer with any reasoning trace removed.
func chat(ctx context.Context, client *http.Client, endpoint, modelName string, msgs []chatMessage, includeThink bool) (string, *model.SysAgentUsage, error) {
	text, calls, usage, err := chatRound(ctx, client, endpoint, modelName, msgs, nil, includeThink)
	if err == nil && (text == "" || len(calls) > 0) {
		return "", nil, fmt.Errorf("the model returned no final answer")
	}
	return text, usage, err
}

func chatRound(ctx context.Context, client *http.Client, endpoint, modelName string, msgs []chatMessage, tools []chatTool, includeThink bool) (string, []chatToolCall, *model.SysAgentUsage, error) {
	body, err := marshalChatRequest(modelName, msgs, tools, includeThink)
	if err != nil {
		return "", nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return "", nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	started := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, nil, fmt.Errorf("the local model request failed or timed out")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, nil, fmt.Errorf("the model server answered HTTP %d", resp.StatusCode)
	}
	return decodeChatResponse(resp.Body, modelName, started)
}

func marshalChatRequest(modelName string, msgs []chatMessage, tools []chatTool, includeThink bool) ([]byte, error) {
	request := map[string]any{
		"model":       modelName,
		"messages":    msgs,
		"temperature": 0.2,
		"max_tokens":  chatMaxTokens,
		"stream":      false,
	}
	if includeThink {
		// Ollama's switch for reasoning models (qwen3 et al): answer, do
		// not spend the budget on a trace.
		request["think"] = false
	}
	if len(tools) > 0 {
		request["tools"] = tools
	}
	body, err := json.Marshal(request)
	if err != nil || len(body) > chatContextBytes {
		return nil, fmt.Errorf("the model request exceeds the context budget")
	}
	return body, nil
}

func decodeChatResponse(reader io.Reader, modelName string, started time.Time) (string, []chatToolCall, *model.SysAgentUsage, error) {
	var out struct {
		Choices []struct {
			Message struct {
				Content          string         `json:"content"`
				Reasoning        string         `json:"reasoning"`
				ReasoningContent string         `json:"reasoning_content"`
				ToolCalls        []chatToolCall `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
		PromptEvalCount    int   `json:"prompt_eval_count"`
		EvalCount          int   `json:"eval_count"`
		PromptEvalDuration int64 `json:"prompt_eval_duration"`
		EvalDuration       int64 `json:"eval_duration"`
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxChatResponseBytes+1))
	if err != nil || len(data) > maxChatResponseBytes {
		return "", nil, nil, fmt.Errorf("the model response is unavailable or exceeds the response budget")
	}
	if json.Unmarshal(data, &out) != nil {
		return "", nil, nil, fmt.Errorf("the model server's answer is not valid JSON")
	}
	if len(out.Choices) == 0 {
		return "", nil, nil, fmt.Errorf("the model returned no answer")
	}
	text := strings.TrimSpace(thinkRE.ReplaceAllString(out.Choices[0].Message.Content, ""))
	if text == "" && len(out.Choices[0].Message.ToolCalls) == 0 {
		for _, fallback := range []string{out.Choices[0].Message.ReasoningContent, out.Choices[0].Message.Reasoning} {
			if candidate := strings.TrimSpace(thinkRE.ReplaceAllString(fallback, "")); candidate != "" {
				text = candidate
				break
			}
		}
	}
	if text == "" && len(out.Choices[0].Message.ToolCalls) == 0 {
		return "", nil, nil, fmt.Errorf("the model returned an empty answer")
	}
	usage := &model.SysAgentUsage{Model: modelName, PromptTokens: out.Usage.PromptTokens,
		CompletionTokens: out.Usage.CompletionTokens, ElapsedMS: time.Since(started).Milliseconds(),
		ToolCalls: len(out.Choices[0].Message.ToolCalls)}
	if usage.PromptTokens == 0 {
		usage.PromptTokens = out.PromptEvalCount
	}
	if usage.CompletionTokens == 0 {
		usage.CompletionTokens = out.EvalCount
	}
	if out.PromptEvalDuration > 0 {
		usage.PromptTokensPerSecond = float64(usage.PromptTokens) * 1e9 / float64(out.PromptEvalDuration)
	}
	if out.EvalDuration > 0 {
		usage.OutputTokensPerSecond = float64(usage.CompletionTokens) * 1e9 / float64(out.EvalDuration)
	}
	return text, out.Choices[0].Message.ToolCalls, usage, nil
}

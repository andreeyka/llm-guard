package protocol

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/andreeyka/llm-guard/engine/domain"
)

const secret = "canary.person@corp-example.com"

// fixture is one registered type in a minimal valid request. @@ marks every
// place the type carries model-visible text; media fixtures carry none.
type fixture struct {
	body  string
	media bool
}

func chatPart(p string) string { return `{"messages":[{"role":"user","content":[` + p + `]}]}` }
func respPart(p string) string { return `{"input":[{"role":"user","content":[` + p + `]}]}` }
func respItem(i string) string { return `{"input":[` + i + `]}` }
func claudePart(p string) string {
	return `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[` + p + `]}]}`
}
func geminiPartBody(p string) string { return `{"contents":[{"role":"user","parts":[` + p + `]}]}` }

var registryFixtures = map[domain.WireFormat]map[string]fixture{
	domain.WireFormatOpenAIChat: {
		"text":        {body: chatPart(`{"type":"text","text":"@@"}`)},
		"refusal":     {body: chatPart(`{"type":"refusal","refusal":"@@"}`)},
		"image_url":   {body: chatPart(`{"type":"image_url","image_url":{"url":"https://x.test/a.png"}}`), media: true},
		"input_audio": {body: chatPart(`{"type":"input_audio","input_audio":{"data":"AAAA","format":"wav"}}`), media: true},
		"file":        {body: chatPart(`{"type":"file","file":{"file_id":"f1"}}`), media: true},
	},
	domain.WireFormatOpenAIResponses: {
		"input_text":     {body: respPart(`{"type":"input_text","text":"@@"}`)},
		"output_text":    {body: respPart(`{"type":"output_text","text":"@@"}`)},
		"summary_text":   {body: respPart(`{"type":"summary_text","text":"@@"}`)},
		"reasoning_text": {body: respPart(`{"type":"reasoning_text","text":"@@"}`)},
		"refusal":        {body: respPart(`{"type":"refusal","refusal":"@@"}`)},
		"input_image":    {body: respPart(`{"type":"input_image","image_url":"https://x.test/a.png"}`), media: true},
		"input_file":     {body: respPart(`{"type":"input_file","file_id":"f1"}`), media: true},
		"input_audio":    {body: respPart(`{"type":"input_audio","input_audio":{"data":"AAAA","format":"wav"}}`), media: true},
	},
	domain.WireFormatClaude: {
		"text":                   {body: claudePart(`{"type":"text","text":"@@"}`)},
		"thinking":               {body: claudePart(`{"type":"thinking","thinking":"@@"}`)},
		"redacted_thinking":      {body: claudePart(`{"type":"redacted_thinking","data":"x"}`), media: true},
		"image":                  {body: claudePart(`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}`), media: true},
		"container_upload":       {body: claudePart(`{"type":"container_upload","file_id":"f1"}`), media: true},
		"tool_use":               {body: claudePart(`{"type":"tool_use","id":"t","name":"f","input":{"a":"@@"}}`)},
		"server_tool_use":        {body: claudePart(`{"type":"server_tool_use","id":"t","name":"web_search","input":{"query":"@@"}}`)},
		"mcp_tool_use":           {body: claudePart(`{"type":"mcp_tool_use","id":"t","name":"f","server_name":"s","input":{"a":"@@"}}`)},
		"tool_result":            {body: claudePart(`{"type":"tool_result","tool_use_id":"t","content":[{"type":"text","text":"@@"},{"type":"document","source":{"type":"text","media_type":"text/plain","data":"@@"}}]}`)},
		"mcp_tool_result":        {body: claudePart(`{"type":"mcp_tool_result","tool_use_id":"t","content":"@@"}`)},
		"document":               {body: claudePart(`{"type":"document","title":"@@","context":"@@","source":{"type":"text","media_type":"text/plain","data":"@@"}},{"type":"document","source":{"type":"content","content":[{"type":"text","text":"@@"}]}},{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"AAAA"}}`)},
		"search_result":          {body: claudePart(`{"type":"search_result","source":"@@","title":"@@","content":[{"type":"text","text":"@@"}]}`)},
		"web_search_tool_result": {body: claudePart(`{"type":"web_search_tool_result","tool_use_id":"t","content":[{"type":"web_search_result","url":"https://x.test","title":"@@","encrypted_content":"zz"}]}`)},
	},
}

var geminiFixtures = map[string]fixture{
	"text":                  {body: geminiPartBody(`{"text":"@@"}`)},
	"functionCall":          {body: geminiPartBody(`{"functionCall":{"name":"f","args":{"a":"@@"}}}`)},
	"function_call":         {body: geminiPartBody(`{"function_call":{"name":"f","args":{"a":"@@"}}}`)},
	"functionResponse":      {body: geminiPartBody(`{"functionResponse":{"name":"f","response":{"a":"@@"}}}`)},
	"function_response":     {body: geminiPartBody(`{"function_response":{"name":"f","response":{"a":"@@"}}}`)},
	"executableCode":        {body: geminiPartBody(`{"executableCode":{"language":"PYTHON","code":"print('@@')"}}`)},
	"executable_code":       {body: geminiPartBody(`{"executable_code":{"language":"PYTHON","code":"print('@@')"}}`)},
	"codeExecutionResult":   {body: geminiPartBody(`{"codeExecutionResult":{"outcome":"OUTCOME_OK","output":"@@"}}`)},
	"code_execution_result": {body: geminiPartBody(`{"code_execution_result":{"outcome":"OUTCOME_OK","output":"@@"}}`)},
	"inlineData":            {body: geminiPartBody(`{"inlineData":{"mimeType":"image/png","data":"AAAA"}}`), media: true},
	"inline_data":           {body: geminiPartBody(`{"inline_data":{"mime_type":"image/png","data":"AAAA"}}`), media: true},
	"fileData":              {body: geminiPartBody(`{"fileData":{"mimeType":"video/mp4","fileUri":"gs://b/v"}}`), media: true},
	"file_data":             {body: geminiPartBody(`{"file_data":{"mime_type":"video/mp4","file_uri":"gs://b/v"}}`), media: true},
	"videoMetadata":         {body: geminiPartBody(`{"fileData":{"mimeType":"video/mp4","fileUri":"gs://b/v"},"videoMetadata":{"startOffset":"1s"}}`), media: true},
	"video_metadata":        {body: geminiPartBody(`{"file_data":{"mime_type":"video/mp4","file_uri":"gs://b/v"},"video_metadata":{"start_offset":"1s"}}`), media: true},
	"thought":               {body: geminiPartBody(`{"text":"plan","thought":true}`), media: true},
	"thoughtSignature":      {body: geminiPartBody(`{"text":"plan","thoughtSignature":"c2ln"}`), media: true},
	"thought_signature":     {body: geminiPartBody(`{"text":"plan","thought_signature":"c2ln"}`), media: true},
	"partMetadata":          {body: geminiPartBody(`{"text":"plan","partMetadata":{"k":"v"}}`), media: true},
	"part_metadata":         {body: geminiPartBody(`{"text":"plan","part_metadata":{"k":"v"}}`), media: true},
}

var responsesItemFixtures = map[string]fixture{
	"":                        {body: respItem(`{"role":"user","content":"@@"}`)},
	"message":                 {body: respItem(`{"type":"message","role":"user","content":[{"type":"input_text","text":"@@"}]}`)},
	"function_call":           {body: respItem(`{"type":"function_call","call_id":"c","name":"f","arguments":"{\"a\":\"@@\"}"}`)},
	"function_call_output":    {body: respItem(`{"type":"function_call_output","call_id":"c","output":"@@"}`)},
	"custom_tool_call":        {body: respItem(`{"type":"custom_tool_call","call_id":"c","name":"f","input":"@@"}`)},
	"custom_tool_call_output": {body: respItem(`{"type":"custom_tool_call_output","call_id":"c","output":[{"type":"input_text","text":"@@"}]}`)},
	"reasoning":               {body: respItem(`{"type":"reasoning","id":"r","summary":[{"type":"summary_text","text":"@@"}],"content":[{"type":"reasoning_text","text":"@@"}],"encrypted_content":"zz"}`)},
	"web_search_call":         {body: respItem(`{"type":"web_search_call","id":"w","status":"completed","action":{"type":"search","query":"@@"}}`)},
	"computer_call":           {body: respItem(`{"type":"computer_call","id":"c","call_id":"c","status":"completed","action":{"type":"type","text":"@@"},"pending_safety_checks":[]}`)},
	"local_shell_call":        {body: respItem(`{"type":"local_shell_call","id":"l","call_id":"c","status":"completed","action":{"type":"exec","command":["echo","@@"],"env":{}}}`)},
	"local_shell_call_output": {body: respItem(`{"type":"local_shell_call_output","id":"l","output":"@@"}`)},
	"shell_call":              {body: respItem(`{"type":"shell_call","call_id":"c","action":{"commands":["echo @@"]}}`)},
	"shell_call_output":       {body: respItem(`{"type":"shell_call_output","call_id":"c","output":[{"stdout":"@@","stderr":"@@","outcome":{"type":"exit","exit_code":0}}]}`)},
	"apply_patch_call":        {body: respItem(`{"type":"apply_patch_call","call_id":"c","status":"completed","operation":{"type":"update_file","path":"a.txt","diff":"+@@"}}`)},
	"apply_patch_call_output": {body: respItem(`{"type":"apply_patch_call_output","call_id":"c","status":"completed","output":"@@"}`)},
	"file_search_call":        {body: respItem(`{"type":"file_search_call","id":"f","status":"completed","queries":["@@"],"results":[{"file_id":"x","filename":"a.txt","text":"@@"}]}`)},
	"code_interpreter_call":   {body: respItem(`{"type":"code_interpreter_call","id":"c","status":"completed","container_id":"k","code":"print('@@')","outputs":[{"type":"logs","logs":"@@"}]}`)},
	"mcp_call":                {body: respItem(`{"type":"mcp_call","id":"m","server_label":"s","name":"t","arguments":"{\"a\":\"@@\"}","output":"@@","error":"@@"}`)},
	"mcp_approval_request":    {body: respItem(`{"type":"mcp_approval_request","id":"m","server_label":"s","name":"t","arguments":"{\"a\":\"@@\"}"}`)},
	"mcp_approval_response":   {body: respItem(`{"type":"mcp_approval_response","approval_request_id":"m","approve":false,"reason":"@@"}`)},
	"mcp_list_tools":          {body: respItem(`{"type":"mcp_list_tools","id":"m","server_label":"s","tools":[{"name":"t","description":"@@","input_schema":{}}],"error":"@@"}`)},
	"additional_tools":        {body: respItem(`{"type":"additional_tools","role":"developer","tools":[{"type":"function","name":"t","description":"@@","parameters":{}}]}`)},
	"image_generation_call":   {body: respItem(`{"type":"image_generation_call","id":"i","status":"completed","result":"AAAA"}`), media: true},
	"computer_call_output":    {body: respItem(`{"type":"computer_call_output","call_id":"c","output":{"type":"computer_screenshot","image_url":"https://x.test/s.png"}}`), media: true},
	"item_reference":          {body: respItem(`{"type":"item_reference","id":"x"}`), media: true},
	"compaction":              {body: respItem(`{"type":"compaction","encrypted_content":"zz"}`), media: true},
	"configuration_update":    {body: respItem(`{"type":"configuration_update","reasoning":{"effort":"low"}}`), media: true},
}

// walkMasked masks every occurrence of the secret the walker shows and
// returns the masked body, the number of edits and the walker error.
func walkMasked(t *testing.T, format domain.WireFormat, body string) (string, int, error) {
	t.Helper()
	doc, err := PrepareRequestDocument([]byte(body))
	if err != nil {
		t.Fatalf("fixture is not JSON: %s", body)
	}
	res, err := doc.RedactFields(format, func(f Field) ([]domain.BodyEdit, error) {
		var edits []domain.BodyEdit
		for at := 0; ; {
			i := strings.Index(f.Text[at:], secret)
			if i < 0 {
				return edits, nil
			}
			edits = append(edits, domain.BodyEdit{Start: at + i, End: at + i + len(secret), Replacement: "MASKED"})
			at += i + len(secret)
		}
	})
	if err != nil {
		return "", 0, err
	}
	out, err := ApplyBodyEdits(doc.Body, res.Edits)
	return string(out), len(res.Edits), err
}

// check runs one fixture: text-bearing types leave no secret behind and edit
// every place marked @@; media types are accepted unchanged.
func check(t *testing.T, format domain.WireFormat, name string, f fixture) {
	t.Helper()
	body := strings.ReplaceAll(f.body, "@@", secret)
	out, edits, err := walkMasked(t, format, body)
	if err != nil {
		t.Errorf("%s %q refused: %v", format, name, err)
		return
	}
	if strings.Contains(out, secret) {
		t.Errorf("%s %q leaves text unmasked: %s", format, name, out)
	}
	if want := strings.Count(f.body, "@@"); !f.media && (want == 0 || edits != want) {
		t.Errorf("%s %q: %d edits for %d texts", format, name, edits, want)
	}
}

// TestRegistryCoversEveryFormat walks every registered item and part type of
// the four formats. No text a registered type carries may pass unmasked
// while the walk succeeds (the engine's Coverage.Complete); every registered
// type needs a fixture, so a new entry cannot skip this test; and a type
// outside the registries is refused.
func TestRegistryCoversEveryFormat(t *testing.T) {
	for format, parts := range partRegistry {
		fixtures := registryFixtures[format]
		for _, name := range slices.Sorted(maps.Keys(parts)) {
			f, ok := fixtures[name]
			if !ok {
				t.Errorf("%s part %q has no fixture", format, name)
				continue
			}
			check(t, format, name, f)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(geminiMembers)) {
		f, ok := geminiFixtures[name]
		if !ok {
			t.Errorf("gemini member %q has no fixture", name)
			continue
		}
		check(t, domain.WireFormatGemini, name, f)
	}
	for _, name := range slices.Sorted(maps.Keys(responsesItems)) {
		f, ok := responsesItemFixtures[name]
		if !ok {
			t.Errorf("responses item %q has no fixture", name)
			continue
		}
		check(t, domain.WireFormatOpenAIResponses, name, f)
	}
	// Members sent to the provider but not to the model.
	for format := range providerMembers {
		messages := map[domain.WireFormat]string{domain.WireFormatOpenAIChat: "messages", domain.WireFormatOpenAIResponses: "input"}[format]
		check(t, format, "metadata", fixture{body: `{"` + messages + `":[],"metadata":{"ticket":"@@","owner":"@@","a/b":"@@","@@":"x"}}`})
		check(t, format, "null metadata", fixture{body: `{"` + messages + `":[],"metadata":null}`, media: true})
		for _, body := range []string{`{"metadata":{"n":1}}`, `{"metadata":{"o":{"t":"@@"}}}`, `{"metadata":"@@"}`, `{"metadata":["@@"]}`} {
			if _, _, err := walkMasked(t, format, strings.ReplaceAll(body, "@@", secret)); err == nil {
				t.Errorf("%s accepted %s", format, body)
			}
		}
	}
	// Members of a message besides content.
	check(t, domain.WireFormatOpenAIChat, "message members", fixture{body: `{"messages":[{"role":"assistant","content":null,"refusal":"@@",` +
		`"function_call":{"name":"f","arguments":"{\"a\":\"@@\"}"},"tool_calls":[{"id":"c","type":"function","function":{"name":"f","arguments":"{\"b\":\"@@\"}"}}]}]}`})
	check(t, domain.WireFormatOpenAIResponses, "hosted call family", fixture{body: respItem(`{"type":"future_hosted_call","id":"x","action":{"q":"@@"},"extra":"@@"}`)})
	check(t, domain.WireFormatGemini, "system instruction", fixture{body: `{"systemInstruction":{"parts":[{"text":"@@"},{"executableCode":{"code":"@@"}}]},"contents":[]}`})

	refused := map[domain.WireFormat][]string{
		domain.WireFormatOpenAIChat:      {chatPart(`{"type":"input_text","text":"@@"}`), chatPart(`{"type":"future","text":"@@"}`), chatPart(`{"text":"@@"}`)},
		domain.WireFormatOpenAIResponses: {respItem(`{"type":"future_text","payload":"@@"}`), respPart(`{"type":"text","text":"@@"}`), respItem(`{"type":"future_call","payload":"@@"}`)},
		domain.WireFormatClaude: {claudePart(`{"type":"future","text":"@@"}`), claudePart(`{"type":"document","source":{"type":"future","data":"@@"}}`),
			claudePart(`{"type":"input_text","text":"@@"}`)},
		domain.WireFormatGemini: {geminiPartBody(`{"futureText":"@@"}`), geminiPartBody(`{"executableCode":"@@"}`), geminiPartBody(`{"text":"@@","thought":true}`)},
	}
	for format, bodies := range refused {
		for _, body := range bodies {
			if _, _, err := walkMasked(t, format, strings.ReplaceAll(body, "@@", secret)); err == nil {
				t.Errorf("%s accepted %s", format, body)
			}
		}
	}
}

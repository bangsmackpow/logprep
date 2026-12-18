//go:build windows

package eventlog

import (
	"strings"
	"testing"
	"time"
)

const sampleEventXML = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager' Guid='{555908d1-a6d7-4695-8e1e-26931d2012f4}' EventSourceName='Service Control Manager'/><EventID Qualifiers='49152'>7031</EventID><Version>0</Version><Level>2</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x8080000000000000</Keywords><TimeCreated SystemTime='2026-12-18T16:02:11.1234567Z'/><EventRecordID>123456</EventRecordID><Correlation/><Execution ProcessID='100' ThreadID='200'/><Channel>System</Channel><Computer>HOST1</Computer><Security UserID='S-1-5-18'/></System><EventData><Data Name='param1'>Print Spooler</Data><Data Name='param2'>3</Data></EventData></Event>`

func TestParseEventXML(t *testing.T) {
	pe, ok := parseEventXML(sampleEventXML)
	if !ok {
		t.Fatal("parseEventXML failed")
	}
	if got := pe.When.UTC().Format("2006-01-02T15:04:05.999999999Z"); got != "2026-12-18T16:02:11.1234567Z" {
		t.Errorf("When = %s", got)
	}
	if pe.Provider != "Service Control Manager" || pe.EventID != 7031 || pe.Level != 2 || pe.RecordID != 123456 {
		t.Errorf("unexpected system fields: %+v", pe)
	}
	if pe.Channel != "System" || pe.Computer != "HOST1" || pe.User != "S-1-5-18" {
		t.Errorf("unexpected channel/computer/user: %+v", pe)
	}
	if len(pe.Data) != 2 || pe.Data[0].Name != "param1" || pe.Data[0].Value != "Print Spooler" || pe.Data[1].Name != "param2" || pe.Data[1].Value != "3" {
		t.Errorf("unexpected data: %+v", pe.Data)
	}
	if pe.Fallback != "param1=Print Spooler; param2=3" {
		t.Errorf("Fallback = %q", pe.Fallback)
	}
}

func TestParseEventXMLUserDataFallback(t *testing.T) {
	xmlText := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Foo'/><EventID>42</EventID><Level>3</Level><TimeCreated SystemTime='2026-12-18T16:02:11.0000000Z'/><EventRecordID>7</EventRecordID><Channel>Microsoft-Windows-Foo/Operational</Channel><Computer>HOST1</Computer></System><UserData><EventXML xmlns='Foo'><Param1>alpha</Param1><Param2>beta</Param2></EventXML></UserData></Event>`
	pe, ok := parseEventXML(xmlText)
	if !ok {
		t.Fatal("parseEventXML failed")
	}
	if len(pe.Data) != 0 {
		t.Errorf("expected no EventData, got %+v", pe.Data)
	}
	if pe.Fallback != "alpha beta" {
		t.Errorf("Fallback = %q, want %q", pe.Fallback, "alpha beta")
	}
	if pe.Provider != "Microsoft-Windows-Foo" || pe.EventID != 42 || pe.Level != 3 {
		t.Errorf("unexpected fields: %+v", pe)
	}
}

func TestParseEventXMLInvalid(t *testing.T) {
	if _, ok := parseEventXML("<Event><System>"); ok {
		t.Fatal("expected parse failure for truncated XML")
	}
	if _, ok := parseEventXML(`<Event><System><TimeCreated SystemTime='not-a-time'/></System></Event>`); ok {
		t.Fatal("expected parse failure for invalid timestamp")
	}
}

func TestNormalizeMessage(t *testing.T) {
	got := normalizeMessage("  hello\r\nworld  \r\n")
	if got != "hello\nworld" {
		t.Errorf("normalizeMessage = %q", got)
	}
	if normalizeMessage("a\x00") != "a" {
		t.Errorf("trailing NUL not stripped")
	}
}

func TestBuildQuery(t *testing.T) {
	since := time.Date(2026, 12, 15, 16, 0, 0, 123456789, time.UTC)
	until := time.Date(2026, 12, 18, 16, 0, 0, 123456789, time.UTC)
	got := BuildQuery(since, until, []int{1, 2, 3})
	want := "*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[@SystemTime>='2026-12-15T16:00:00.123Z'] and TimeCreated[@SystemTime<='2026-12-18T16:00:00.124Z']]]"
	if got != want {
		t.Errorf("BuildQuery =\n%s\nwant:\n%s", got, want)
	}
	got = BuildQuery(since, until, nil)
	if strings.Contains(got, "Level=") {
		t.Errorf("nil levels should not filter by level: %s", got)
	}
	// Exact millisecond bounds should not be bumped.
	exact := time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC)
	got = BuildQuery(exact, exact, []int{2})
	if !strings.Contains(got, ">='2026-12-18T16:00:00.000Z'") || !strings.Contains(got, "<='2026-12-18T16:00:00.000Z'") {
		t.Errorf("exact ms bounds wrong: %s", got)
	}
}

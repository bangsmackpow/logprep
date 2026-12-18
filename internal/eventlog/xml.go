//go:build windows

package eventlog

import (
	"encoding/xml"
	"strings"
	"time"

	"logprep/internal/model"
)

type xmlEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
			Guid string `xml:"Guid,attr"`
		} `xml:"Provider"`
		EventID     int `xml:"EventID"`
		Level       int `xml:"Level"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		EventRecordID int64  `xml:"EventRecordID"`
		Channel       string `xml:"Channel"`
		Computer      string `xml:"Computer"`
		Security      struct {
			UserID string `xml:"UserID,attr"`
		} `xml:"Security"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
	UserData struct {
		Inner string `xml:",innerxml"`
	} `xml:"UserData"`
}

type parsedEvent struct {
	When     time.Time
	Channel  string
	Provider string
	Computer string
	User     string
	EventID  int
	Level    int
	RecordID int64
	Data     []model.Field
	UserData string
	Fallback string
}

// parseEventXML parses the raw XML returned by EvtRender.
func parseEventXML(xmlText string) (parsedEvent, bool) {
	var raw xmlEvent
	if err := xml.Unmarshal([]byte(xmlText), &raw); err != nil {
		return parsedEvent{}, false
	}
	ts := strings.TrimSpace(raw.System.TimeCreated.SystemTime)
	when, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		when, err = time.Parse("2006-01-02T15:04:05.999999999Z07:00", ts)
		if err != nil {
			return parsedEvent{}, false
		}
	}
	p := parsedEvent{
		When:     when.UTC(),
		Channel:  strings.TrimSpace(raw.System.Channel),
		Provider: strings.TrimSpace(raw.System.Provider.Name),
		Computer: strings.TrimSpace(raw.System.Computer),
		User:     strings.TrimSpace(raw.System.Security.UserID),
		EventID:  raw.System.EventID,
		Level:    raw.System.Level,
		RecordID: raw.System.EventRecordID,
	}
	if p.Provider == "" {
		p.Provider = strings.Trim(raw.System.Provider.Guid, "{}")
	}
	for _, d := range raw.EventData.Data {
		p.Data = append(p.Data, model.Field{Name: strings.TrimSpace(d.Name), Value: strings.TrimSpace(d.Value)})
	}
	p.UserData = innerXMLText(raw.UserData.Inner)
	p.Fallback = fallbackMessage(p.Data, p.UserData, xmlText)
	return p, true
}

// innerXMLText extracts concatenated character data from an XML fragment.
func innerXMLText(inner string) string {
	inner = strings.TrimSpace(inner)
	if inner == "" {
		return ""
	}
	dec := xml.NewDecoder(strings.NewReader("<root>" + inner + "</root>"))
	var parts []string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if cd, ok := tok.(xml.CharData); ok {
			if t := strings.TrimSpace(string(cd)); t != "" {
				parts = append(parts, t)
			}
		}
	}
	return strings.Join(parts, " ")
}

// xmlText is a fallback that strips tags from arbitrary XML.
func xmlText(s string) string {
	return innerXMLText(s)
}

// fallbackMessage builds a readable message from EventData/UserData when the
// provider's message resource cannot be rendered (e.g. offline .evtx files
// from another machine).
func fallbackMessage(data []model.Field, userData, _ string) string {
	var parts []string
	for _, d := range data {
		v := d.Value
		if v == "" {
			continue
		}
		if d.Name != "" {
			parts = append(parts, d.Name+"="+v)
		} else {
			parts = append(parts, v)
		}
	}
	if len(parts) > 0 {
		return strings.Join(parts, "; ")
	}
	return userData
}

func normalizeMessage(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimSpace(s)
	s = strings.TrimRight(s, "\x00")
	return s
}

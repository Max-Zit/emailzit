// Package dmarc reads DMARC aggregate reports (RFC 7489, appendix C): the
// XML files receivers such as Google and Microsoft mail every day to the
// address in a domain's rua= tag, usually zipped or gzipped and attached.
package dmarc

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/netip"
	"path"
	"strings"
	"time"
)

// Limits: a report bigger than this is not read.
const (
	MaxMessage = 25 << 20
	maxXML     = 20 << 20
	maxRecords = 20000
	maxParts   = 20
	// maxUnpacked is what all parts and files of one message may unpack to
	// together: a zip of many files or a gzip bomb stops here, not at
	// maxParts × maxParts × maxXML.
	maxUnpacked = 50 << 20
)

// Report is one aggregate report.
type Report struct {
	Org     string
	Email   string
	ID      string
	Begin   time.Time
	End     time.Time
	Domain  string // the policy's domain (policy_published)
	Policy  string
	Records []Record
}

// Record is a row: mail from one address with one result.
type Record struct {
	SourceIP    netip.Addr
	Count       int
	Disposition string // none, quarantine, reject
	DKIM        bool   // DMARC-aligned DKIM pass
	SPF         bool   // DMARC-aligned SPF pass
	HeaderFrom  string
}

// Pass is true when the mail passed DMARC.
func (r Record) Pass() bool { return r.DKIM || r.SPF }

// ErrNoReport means the message holds no aggregate report.
var ErrNoReport = errors.New("no DMARC aggregate report in the message")

// ParseMessage finds the reports in a mail message (attached or as the body).
func ParseMessage(r io.Reader) ([]*Report, error) {
	msg, err := mail.ReadMessage(io.LimitReader(r, MaxMessage))
	if err != nil {
		return nil, err
	}
	var out []*Report
	parts := 0
	b := &budget{left: maxUnpacked}
	var walk func(h textHeader, body io.Reader, depth int) error
	walk = func(h textHeader, body io.Reader, depth int) error {
		ct, params, _ := mime.ParseMediaType(h.Get("Content-Type"))
		if strings.HasPrefix(ct, "multipart/") {
			if depth > 3 || params["boundary"] == "" {
				return nil
			}
			mr := multipart.NewReader(body, params["boundary"])
			for {
				p, err := mr.NextPart()
				if err != nil {
					return nil // end or a broken part: what was found stays
				}
				if parts++; parts > maxParts {
					return nil
				}
				if err := walk(p.Header, p, depth+1); err != nil {
					return err
				}
			}
		}
		name := filename(h, params)
		kind := kindOf(ct, name)
		if kind == "" {
			return nil
		}
		out = append(out, unpack(kind, decode(h.Get("Content-Transfer-Encoding"), body), b)...)
		return nil
	}
	if err := walk(msg.Header, msg.Body, 0); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, ErrNoReport
	}
	return out, nil
}

type textHeader interface{ Get(string) string }

func filename(h textHeader, params map[string]string) string {
	if n := params["name"]; n != "" {
		return n
	}
	if _, p, err := mime.ParseMediaType(h.Get("Content-Disposition")); err == nil {
		return p["filename"]
	}
	return ""
}

// kindOf says how a part is packed: zip, gzip, xml or "" (not a report).
func kindOf(ct, name string) string {
	name = strings.ToLower(name)
	switch {
	case ct == "application/zip" || ct == "application/x-zip-compressed" || strings.HasSuffix(name, ".zip"):
		return "zip"
	case ct == "application/gzip" || ct == "application/x-gzip" || strings.HasSuffix(name, ".gz"):
		return "gzip"
	case ct == "text/xml" || ct == "application/xml" || strings.HasSuffix(name, ".xml"):
		return "xml"
	}
	return ""
}

func decode(enc string, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, &skipSpace{r: r})
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	}
	return r
}

// skipSpace drops the line breaks of base64 text.
type skipSpace struct{ r io.Reader }

func (s *skipSpace) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	j := 0
	for _, c := range p[:n] {
		if c != '\r' && c != '\n' && c != ' ' && c != '\t' {
			p[j] = c
			j++
		}
	}
	return j, err
}

// budget is what is left of maxUnpacked for one message.
type budget struct{ left int64 }

var errBudget = errors.New("the message unpacks to too much data")

// budgetReader counts what is read against the budget of the message.
type budgetReader struct {
	r io.Reader
	b *budget
}

func (br *budgetReader) Read(p []byte) (int, error) {
	if br.b.left <= 0 {
		return 0, errBudget
	}
	if int64(len(p)) > br.b.left {
		p = p[:br.b.left]
	}
	n, err := br.r.Read(p)
	br.b.left -= int64(n)
	return n, err
}

// unpack parses the reports of one part (a zip may hold several). Each
// XML file is parsed while it is unpacked, so only one file is open at a
// time and nothing unpacked is kept beyond the records of the report;
// all of it counts against the message's budget.
func unpack(kind string, r io.Reader, b *budget) []*Report {
	parse := func(x io.Reader) []*Report {
		if b.left <= 0 {
			return nil
		}
		rep, err := Parse(&budgetReader{r: x, b: b})
		if err != nil {
			return nil
		}
		return []*Report{rep}
	}
	switch kind {
	case "xml":
		return parse(r)
	case "gzip":
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil
		}
		return parse(zr)
	case "zip":
		// a zip needs random access, so the packed part is read whole; it is
		// a piece of the message, which MaxMessage bounds
		data, err := io.ReadAll(io.LimitReader(r, MaxMessage))
		if err != nil {
			return nil
		}
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil
		}
		var out []*Report
		for i, f := range zr.File {
			if i >= maxParts || b.left <= 0 {
				break
			}
			if !strings.EqualFold(path.Ext(f.Name), ".xml") {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				continue
			}
			out = append(out, parse(rc)...)
			_ = rc.Close()
		}
		return out
	}
	return nil
}

type xmlMetadata struct {
	Org   string `xml:"org_name"`
	Email string `xml:"email"`
	ID    string `xml:"report_id"`
	Range struct {
		Begin int64 `xml:"begin"`
		End   int64 `xml:"end"`
	} `xml:"date_range"`
}

type xmlPolicy struct {
	Domain string `xml:"domain"`
	P      string `xml:"p"`
}

type xmlRecord struct {
	Row struct {
		SourceIP  string `xml:"source_ip"`
		Count     int    `xml:"count"`
		Evaluated struct {
			Disposition string `xml:"disposition"`
			DKIM        string `xml:"dkim"`
			SPF         string `xml:"spf"`
		} `xml:"policy_evaluated"`
	} `xml:"row"`
	Identifiers struct {
		HeaderFrom string `xml:"header_from"`
	} `xml:"identifiers"`
}

// Parse reads the XML of one report. It walks the elements one by one and
// decodes one <record> at a time: records past maxRecords are skipped
// without being decoded, so a flood of records costs no memory.
func Parse(r io.Reader) (*Report, error) {
	d := xml.NewDecoder(io.LimitReader(r, maxXML))
	d.Strict = false
	var (
		meta    xmlMetadata
		pol     xmlPolicy
		records []Record
		seen    int
		root    bool
	)
	for done := false; !done; {
		tok, err := d.Token()
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if !root {
				if t.Name.Local != "feedback" {
					return nil, errors.New("not a DMARC aggregate report")
				}
				root = true
				continue
			}
			switch t.Name.Local {
			case "report_metadata":
				err = d.DecodeElement(&meta, &t)
			case "policy_published":
				err = d.DecodeElement(&pol, &t)
			case "record":
				if seen++; seen > maxRecords {
					err = d.Skip()
					break
				}
				var x xmlRecord
				if err = d.DecodeElement(&x, &t); err == nil {
					if rec, ok := x.record(); ok {
						records = append(records, rec)
					}
				}
			default:
				err = d.Skip()
			}
			if err != nil {
				return nil, err
			}
		case xml.EndElement:
			// the children are read whole above, so an end here closes
			// <feedback>: what follows is not read
			done = root
		}
	}
	rep := &Report{Org: clean(meta.Org, 200), Email: clean(meta.Email, 200), ID: clean(meta.ID, 200),
		Domain: strings.ToLower(clean(pol.Domain, 253)), Policy: clean(pol.P, 20), Records: records}
	if rep.ID == "" || rep.Domain == "" || meta.Range.Begin <= 0 || meta.Range.End < meta.Range.Begin {
		return nil, errors.New("not a DMARC aggregate report")
	}
	// A time outside this range does not fit the column it is stored in, and
	// an insert that fails makes the pipe answer a temporary failure, so
	// Postfix would keep the report in the queue and retry it for days.
	if meta.Range.Begin < minReportTime || meta.Range.End > maxReportTime {
		return nil, errors.New("the report covers a time outside what we store")
	}
	rep.Begin, rep.End = time.Unix(meta.Range.Begin, 0).UTC(), time.Unix(meta.Range.End, 0).UTC()
	return rep, nil
}

// record checks and cleans one row; false = not usable.
func (x *xmlRecord) record() (Record, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(x.Row.SourceIP))
	// A count that does not fit an int32 would make the insert fail and the
	// whole report be retried for days; such a row is simply not usable.
	if err != nil || x.Row.Count < 0 || x.Row.Count > math.MaxInt32 {
		return Record{}, false
	}
	return Record{SourceIP: ip.Unmap(), Count: x.Row.Count,
		Disposition: strings.ToLower(clean(x.Row.Evaluated.Disposition, 20)),
		DKIM:        strings.EqualFold(strings.TrimSpace(x.Row.Evaluated.DKIM), "pass"),
		SPF:         strings.EqualFold(strings.TrimSpace(x.Row.Evaluated.SPF), "pass"),
		HeaderFrom:  strings.ToLower(clean(x.Identifiers.HeaderFrom, 253))}, true
}

// clean trims a text of a report and drops control characters.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > max {
		s = s[:max]
	}
	return strings.ToValidUTF8(s, "")
}

// The time a report may cover: 2000-01-01 to 2100-01-01. Outside it the
// value does not fit the column, and a report nobody can store must be
// refused for good instead of being kept in the mail queue.
const (
	minReportTime = 946684800  // 2000-01-01T00:00:00Z
	maxReportTime = 4102444800 // 2100-01-01T00:00:00Z
)

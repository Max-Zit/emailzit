package dmarc

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"strings"
	"testing"
)

const sampleXML = `<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <org_name>google.com</org_name>
    <email>noreply-dmarc-support@google.com</email>
    <report_id>1234567890</report_id>
    <date_range><begin>1793318400</begin><end>1793404799</end></date_range>
  </report_metadata>
  <policy_published><domain>shop.test</domain><adkim>s</adkim><aspf>s</aspf><p>none</p></policy_published>
  <record>
    <row><source_ip>192.0.2.10</source_ip><count>12</count>
      <policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row>
    <identifiers><header_from>shop.test</header_from></identifiers>
  </record>
  <record>
    <row><source_ip>2001:db8::25</source_ip><count>3</count>
      <policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf></policy_evaluated></row>
    <identifiers><header_from>shop.test</header_from></identifiers>
  </record>
</feedback>`

func message(ct, name string, body []byte) string {
	return "From: noreply-dmarc-support@google.com\r\nTo: dmarc-reports@shop.test\r\nSubject: Report domain: shop.test\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n--b1\r\nContent-Type: text/plain\r\n\r\nThis is an aggregate report.\r\n" +
		"--b1\r\nContent-Type: " + ct + "; name=\"" + name + "\"\r\nContent-Disposition: attachment; filename=\"" + name + "\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		wrap(base64.StdEncoding.EncodeToString(body)) + "\r\n--b1--\r\n"
}

func wrap(s string) string {
	var b strings.Builder
	for len(s) > 76 {
		b.WriteString(s[:76] + "\r\n")
		s = s[76:]
	}
	b.WriteString(s)
	return b.String()
}

func TestParseMessage(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(sampleXML))
	_ = zw.Close()
	var zb bytes.Buffer
	z := zip.NewWriter(&zb)
	w, _ := z.Create("google.com!shop.test!1793318400!1793404799.xml")
	_, _ = w.Write([]byte(sampleXML))
	_ = z.Close()
	for name, msg := range map[string]string{
		"gzip": message("application/gzip", "report.xml.gz", gz.Bytes()),
		"zip":  message("application/zip", "report.zip", zb.Bytes()),
		"xml":  message("text/xml", "report.xml", []byte(sampleXML)),
	} {
		reps, err := ParseMessage(strings.NewReader(msg))
		if err != nil || len(reps) != 1 {
			t.Fatalf("%s: %v %v", name, reps, err)
		}
		r := reps[0]
		if r.Org != "google.com" || r.ID != "1234567890" || r.Domain != "shop.test" || len(r.Records) != 2 {
			t.Fatalf("%s: %+v", name, r)
		}
		if !r.Records[0].Pass() || r.Records[1].Pass() || r.Records[0].Count != 12 || r.Records[1].SourceIP.String() != "2001:db8::25" {
			t.Fatalf("%s records: %+v", name, r.Records)
		}
	}
	if _, err := ParseMessage(strings.NewReader("Subject: hi\r\n\r\nplain text\r\n")); err != ErrNoReport {
		t.Fatalf("plain message: %v", err)
	}
}

// padded is a valid report padded with unknown elements to about size
// bytes: the parser skips them, but they count as unpacked data.
func padded(id string, size int) []byte {
	var b bytes.Buffer
	b.WriteString(strings.Replace(sampleXML, "</feedback>", "", 1))
	b.WriteString("<record><row><source_ip>192.0.2.1</source_ip><count>1</count></row></record>")
	pad := "<pad>" + strings.Repeat("x", 64<<10) + "</pad>\n"
	for b.Len() < size {
		b.WriteString(pad)
	}
	b.WriteString("</feedback>")
	return bytes.Replace(b.Bytes(), []byte("1234567890"), []byte(id), 1)
}

// TestUnpackBudget: a zip of many big files stops at the budget of the
// message instead of unpacking maxParts × maxXML.
func TestUnpackBudget(t *testing.T) {
	var zb bytes.Buffer
	z := zip.NewWriter(&zb)
	for i := 0; i < 6; i++ {
		w, _ := z.Create("r" + string(rune('a'+i)) + ".xml")
		_, _ = w.Write(padded(string(rune('a'+i)), 15<<20))
	}
	_ = z.Close()
	b := &budget{left: maxUnpacked}
	reps := unpack("zip", bytes.NewReader(zb.Bytes()), b)
	// 3 × 15 MB fit into 50 MB, the 4th is cut off, the rest is not read
	if len(reps) != 3 || b.left != 0 {
		t.Fatalf("%d reports, %d bytes left", len(reps), b.left)
	}
	// through a whole message: the same
	got, err := ParseMessage(strings.NewReader(message("application/zip", "r.zip", zb.Bytes())))
	if err != nil || len(got) != 3 {
		t.Fatalf("message: %d %v", len(got), err)
	}
}

// TestGzipBomb: a small gzip that unpacks to a gigabyte is read only to
// the limit and refused.
func TestGzipBomb(t *testing.T) {
	var gz bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&gz, gzip.BestSpeed)
	_, _ = zw.Write([]byte("<feedback>"))
	chunk := []byte("<pad>" + strings.Repeat("x", 1<<20) + "</pad>")
	for i := 0; i < 1024; i++ {
		_, _ = zw.Write(chunk)
	}
	_ = zw.Close()
	b := &budget{left: maxUnpacked}
	if reps := unpack("gzip", bytes.NewReader(gz.Bytes()), b); len(reps) != 0 {
		t.Fatal("bomb parsed")
	}
	if read := maxUnpacked - b.left; read > maxXML {
		t.Fatalf("%d bytes unpacked", read)
	}
	if _, err := ParseMessage(strings.NewReader(message("application/gzip", "r.xml.gz", gz.Bytes()))); err != ErrNoReport {
		t.Fatal(err)
	}
}

// TestRecordFlood: records past maxRecords are skipped, not decoded.
func TestRecordFlood(t *testing.T) {
	rec := "<record><row><source_ip>192.0.2.7</source_ip><count>1</count><policy_evaluated><dkim>pass</dkim></policy_evaluated></row></record>\n"
	x := strings.Replace(sampleXML, "</feedback>", strings.Repeat(rec, 3*maxRecords)+"</feedback>", 1)
	r, err := Parse(strings.NewReader(x))
	if err != nil || len(r.Records) != maxRecords {
		t.Fatalf("%v %v", err, r)
	}
	// the metadata may come after the records too
	late := "<feedback>" + strings.Repeat(rec, 3) + sampleXML[strings.Index(sampleXML, "<report_metadata>"):]
	if r, err := Parse(strings.NewReader(late)); err != nil || r.ID != "1234567890" || len(r.Records) != 5 {
		t.Fatalf("late metadata: %v %+v", err, r)
	}
}

// TestReportTimeRange: a report whose time range does not fit what we store
// is refused when it is read, not when it is inserted — an insert that fails
// makes Postfix keep the message in the queue and retry it for days.
func TestReportTimeRange(t *testing.T) {
	xml := func(begin, end, count string) string {
		return `<?xml version="1.0"?><feedback><report_metadata><org_name>o</org_name><email>a@b.test</email>` +
			`<report_id>1</report_id><date_range><begin>` + begin + `</begin><end>` + end + `</end></date_range></report_metadata>` +
			`<policy_published><domain>a.test</domain><p>none</p></policy_published>` +
			`<record><row><source_ip>192.0.2.1</source_ip><count>` + count + `</count>` +
			`<policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>pass</spf></policy_evaluated></row>` +
			`<identifiers><header_from>a.test</header_from></identifiers></record></feedback>`
	}
	// a sound report goes through
	r, err := Parse(strings.NewReader(xml("1764547200", "1764633600", "3")))
	if err != nil {
		t.Fatalf("a sound report: %v", err)
	}
	if len(r.Records) != 1 || r.Records[0].Count != 3 {
		t.Fatalf("records: %+v", r.Records)
	}
	// a time far outside the range is refused
	for _, bad := range [][2]string{{"1", "2"}, {"253402300800", "253402300801"}, {"1764547200", "99999999999"}} {
		if _, err := Parse(strings.NewReader(xml(bad[0], bad[1], "3"))); err == nil {
			t.Errorf("accepted the time range %v", bad)
		}
	}
	// a count that does not fit an int32 drops the row, not the report
	r, err = Parse(strings.NewReader(xml("1764547200", "1764633600", "99999999999")))
	if err != nil {
		t.Fatalf("a report with one impossible row: %v", err)
	}
	if len(r.Records) != 0 {
		t.Fatalf("the impossible row was kept: %+v", r.Records)
	}
}

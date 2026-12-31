// Copyright (C) 2026 Filippos Iliadis (ProxyLink)
// SPDX-License-Identifier: GPL-3.0-only

package supportsvc

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"os"
	"strings"
	"testing"
	"time"
)

type fate struct {
	Ends   bool    `json:"ends_session"`
	Reason *string `json:"reason"`
}

// Every row of the shared table.
func TestEveryEnding(t *testing.T) {
	type row struct {
		Code   uint32
		Word   string
		Before fate  `json:"before_ready"`
		After  fate  `json:"after_ready"`
		ByTool *fate `json:"stopped_by_the_tool"`
	}
	var f struct {
		Exits []row
		Other row `json:"any_other_code"`
	}
	b, err := os.ReadFile("testdata/support-endings.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Exits) != 8 || len(endings) != 8 {
		t.Fatalf("%d rows in the table, %d here", len(f.Exits), len(endings))
	}
	check := func(code uint32, r row) {
		t.Helper()
		want := ""
		if r.Before.Reason != nil {
			want = *r.Before.Reason
		}
		if Why(code) != r.Word || EndsSession(code, false, false) != r.Before.Ends || !r.After.Ends || !EndsSession(code, true, false) ||
			!EndsSession(code, true, true) || Reason(code) != want {
			t.Errorf("code %d: %q ends %v reason %q; the table says %+v", code, Why(code), EndsSession(code, false, false), Reason(code), r)
		}
		if r.ByTool != nil && EndsSession(code, false, true) != r.ByTool.Ends {
			t.Errorf("code %d by the tool", code)
		}
	}
	for i, r := range f.Exits {
		if r.Code != uint32(i+1) {
			t.Errorf("row %d has code %d", i, r.Code)
		}
		check(r.Code, r)
	}
	for _, c := range []uint32{0, 9, ExitCrash, 1067, 0xC0000005} {
		check(c, f.Other)
	}
}

const testVersion = "0.2.0-rc1-lab"

var hexA, hexB = strings.Repeat("a1", 32), strings.Repeat("b2", 32)

func goodConfig() string {
	return `{"v":1,"support":157,"ingest":"10.100.0.1:47901","relay_public":"` + hexA + `","grant_public":"` + hexB + `","version":"` + testVersion + `",
 "tool":{"pid":1234,"image":"C:\\Users\\Μαρία\\ProxyLinkSupport.exe","created":133790000000000000},
 "windows_session":1,"expires_in_ms":3540000,"start_token":"00112233445566778899aabbccddeeff","lang":"el","goes_on":true,"files":false,"clipboard":false}`
}

func TestConfig(t *testing.T) {
	c, err := ParseConfig([]byte(goodConfig()), testVersion)
	if err != nil {
		t.Fatal(err)
	}
	if c.Support != 157 || c.Ingest.String() != "10.100.0.1:47901" || hex.EncodeToString(c.RelayPublic[:]) != hexA || hex.EncodeToString(c.GrantPublic[:]) != hexB ||
		c.Tool != (ToolID{1234, `C:\Users\Μαρία\ProxyLinkSupport.exe`, 133790000000000000}) || c.Session != 1 || c.Expires != 59*time.Minute ||
		hex.EncodeToString(c.StartToken[:]) != "00112233445566778899aabbccddeeff" || c.Lang != "el" {
		t.Fatalf("%+v", c)
	}
	if c.Files || c.Clipboard {
		t.Fatal("files or the clipboard, and the config says false")
	}
	if c, err := ParseConfig([]byte(strings.Replace(goodConfig(), `"clipboard":false`, `"clipboard":true`, 1)), testVersion); err != nil || !c.Clipboard || c.Files {
		t.Fatalf("clipboard true: %+v %v", c, err)
	}
	if c, err := ParseConfig([]byte(strings.Replace(goodConfig(), `"files":false`, `"files":true`, 1)), testVersion); err != nil || !c.Files || c.Clipboard {
		t.Fatalf("files true: %v %v", c.Files, err)
	}
	wide := func(files, v string) string {
		return strings.Replace(goodConfig(), `"files":false`, `"files":`+files+`,"files_wide":`+v, 1)
	}
	if c, err := ParseConfig([]byte(wide("true", "true")), testVersion); err != nil || !c.Files || !c.FilesWide {
		t.Fatalf("files_wide true: %+v %v", c, err)
	}
	for _, w := range [][2]string{{"false", "true"}, {"true", "false"}, {"true", `"true"`}, {"true", "null"}, {"true", "1"}, {"true", `true,"files_wide":true`}} {
		if _, err := ParseConfig([]byte(wide(w[0], w[1])), testVersion); err == nil {
			t.Errorf("files %s with files_wide %s is taken", w[0], w[1])
		}
	}
	bad := map[string][2]string{
		"an extra key":           {`"v":1`, `"v":1,"log":"C:\\x"`},
		"an extra key in tool":   {`"pid":1234`, `"pid":1234,"args":""`},
		"a missing key":          {`,"lang":"el"`, ``},
		"no files":               {`,"files":false`, ``},
		"files twice":            {`"files":false`, `"files":false,"files":false`},
		"files a text":           {`"files":false`, `"files":"false"`},
		"files a number":         {`"files":false`, `"files":0`},
		"files null":             {`"files":false`, `"files":null`},
		"files in capitals":      {`"files":false`, `"files":TRUE`},
		"no goes_on":             {`,"goes_on":true`, ``},
		"goes_on a text":         {`"goes_on":true`, `"goes_on":"true"`},
		"no clipboard":           {`,"clipboard":false`, ``},
		"clipboard twice":        {`"clipboard":false`, `"clipboard":false,"clipboard":false`},
		"clipboard a text":       {`"clipboard":false`, `"clipboard":"true"`},
		"clipboard a number":     {`"clipboard":false`, `"clipboard":1`},
		"clipboard null":         {`"clipboard":false`, `"clipboard":null`},
		"a missing key in tool":  {`"pid":1234,`, ``},
		"a key twice":            {`"v":1`, `"v":1,"v":1`},
		"a key in another case":  {`"lang"`, `"Lang"`},
		"v 2":                    {`"v":1`, `"v":2`},
		"v a text":               {`"v":1`, `"v":"1"`},
		"support a text":         {`"support":157`, `"support":"157"`},
		"support 0":              {`"support":157`, `"support":0`},
		"support with 19 digits": {`"support":157`, `"support":1000000000000000000`},
		"support a fraction":     {`"support":157`, `"support":157.0`},
		"support null":           {`"support":157`, `"support":null`},
		"ingest on the internet": {`10.100.0.1:47901`, `8.8.8.8:47901`},
		"ingest a name":          {`10.100.0.1:47901`, `proxylink.example:47901`},
		"ingest here":            {`10.100.0.1:47901`, `127.0.0.1:47901`},
		"ingest with port 0":     {`10.100.0.1:47901`, `10.100.0.1:0`},
		"ingest over IPv6":       {`10.100.0.1:47901`, `[fd00::1]:47901`},
		"a short key":            {hexA, hexA[2:]},
		"a key in capitals":      {hexA, strings.ToUpper(hexA)},
		"another version":        {testVersion, "0.2.1"},
		"pid 0":                  {`"pid":1234`, `"pid":0`},
		"a negative pid":         {`"pid":1234`, `"pid":-1`},
		"pid too large":          {`"pid":1234`, `"pid":4294967296`},
		"a relative image":       {`C:\\Users`, `Users`},
		"created 0":              {`133790000000000000`, `0`},
		"created as a power":     {`133790000000000000`, `1e17`},
		"session 0":              {`"windows_session":1`, `"windows_session":0`},
		"no console session":     {`"windows_session":1`, `"windows_session":4294967295`},
		"no time":                {`3540000`, `0`},
		"more than 480 minutes":  {`3540000`, `28800001`},
		"a short token":          {`00112233445566778899aabbccddeeff`, `00112233445566778899aabbccddee`},
		"lang null":              {`"lang":"el"`, `"lang":null`},
		"lang a path":            {`"lang":"el"`, `"lang":"../x"`},
		"something after it":     {`"clipboard":false}`, `"clipboard":false} {}`},
		"cut short":              {`"clipboard":false}`, `"clipboard":false`},
		"a list":                 {`{"v":1`, `[{"v":1`},
		"larger than 4096 bytes": {`{"v":1`, strings.Repeat(" ", MaxConfig) + `{"v":1`},
		"not UTF-8":              {"Μαρία", "\xcc"},
		"tool not an object":     {`"tool":{`, `"tool":1,"x":{`},
	}
	for name, r := range bad {
		s := strings.Replace(goodConfig(), r[0], r[1], 1)
		if s == goodConfig() {
			t.Fatalf("%s: the test changes nothing", name)
		}
		if _, err := ParseConfig([]byte(s), testVersion); err == nil {
			t.Errorf("taken: %s", name)
		}
	}
	if _, err := ParseConfig([]byte(strings.Replace(goodConfig(), testVersion, "dev", 1)), "dev"); err == nil {
		t.Error("a program without a version took a config")
	}
	if _, err := ParseConfig(nil, testVersion); err == nil {
		t.Error("an empty file was taken")
	}
}

func TestParentIsTheOneNamed(t *testing.T) {
	c, _ := ParseConfig([]byte(goodConfig()), testVersion)
	good := Facts{Image: `c:\users\μαρία\proxylinksupport.EXE`, Created: 133790000000000000, Session: 1}
	if err := c.CheckTool(good); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]Facts{
		"another program":       {`C:\Users\Μαρία\other.exe`, good.Created, 1},
		"another creation time": {good.Image, good.Created + 1, 1},
		"another session":       {good.Image, good.Created, 2},
		"the service session":   {good.Image, good.Created, 0},
	} {
		if c.CheckTool(f) == nil {
			t.Errorf("taken: %s", name)
		}
	}
}

func TestPubBinExactBytes(t *testing.T) {
	var token [16]byte
	for i := range token {
		token[i] = byte(i)
	}
	got := PubBin(token, bytes.Repeat([]byte{0xEE}, 32))
	want := "504c5350" + "01" + "000102030405060708090a0b0c0d0e0f" + strings.Repeat("ee", 32)
	if len(got) != 53 || hex.EncodeToString(got) != want {
		t.Fatalf("%d bytes: %x", len(got), got)
	}
}

func TestExpiryCountsSleepAndClockChanges(t *testing.T) {
	wall := time.Now() // with Go's own monotonic reading in it, as the service has it
	at := func(w, m time.Duration) time.Duration {
		e, err := NewExpiry(10*time.Minute, wall, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return e.Left(time.Unix(0, wall.Add(w).UnixNano()), time.Hour+m)
	}
	for _, c := range []struct {
		name       string
		wall, mono time.Duration
		left       time.Duration
	}{
		{"one minute", time.Minute, time.Minute, 9 * time.Minute},
		{"the clock set 5 minutes forward", 6 * time.Minute, time.Minute, 4 * time.Minute},
		{"the clock set 5 minutes back", -4 * time.Minute, time.Minute, 9 * time.Minute},
		{"asleep for an hour, both saw it", time.Hour, time.Hour, -50 * time.Minute},
		{"asleep, only the wall clock saw it", time.Hour, time.Second, -50 * time.Minute},
		{"both went back", -time.Minute, -time.Minute, 10 * time.Minute},
	} {
		if got := at(c.wall, c.mono); got != c.left {
			t.Errorf("%s: %s left, want %s", c.name, got, c.left)
		}
	}
	for _, b := range []time.Duration{0, -1, MaxBudget + 1} {
		if _, err := NewExpiry(b, wall, 0); err == nil {
			t.Errorf("a budget of %s", b)
		}
	}
}

func TestExpirySeesAWallJumpThroughGosOwnClock(t *testing.T) {
	start := time.Now()
	e, _ := NewExpiry(10*time.Minute, start, 0)
	if e.startWall != start.Round(0) {
		t.Fatal("the start keeps Go's monotonic reading: a clock set forward would not be seen")
	}
}

func TestRedialTwentyDials(t *testing.T) {
	seen := map[time.Duration]bool{}
	for i := 0; i < 20; i++ {
		d := Redial(rand.Int63n)
		if d < 2*time.Second || d > 3*time.Second {
			t.Fatalf("dial %d after %s", i, d)
		}
		seen[d] = true
	}
	if len(seen) < 2 {
		t.Fatal("no jitter")
	}
	if Redial(func(int64) int64 { return 0 }) != RedialMin || Redial(func(n int64) int64 { return n - 1 }) != RedialMax {
		t.Fatal("the ends")
	}
}

func TestReach(t *testing.T) {
	after := func(r *Reach, ready bool) time.Duration {
		for d := time.Second; ; d += time.Second {
			if r.Step(time.Second, false, ready) {
				return d
			}
			if d > time.Hour {
				t.Fatal("never")
			}
		}
	}
	if d := after(&Reach{}, false); d != time.Minute {
		t.Errorf("before ready: %s", d)
	}
	if d := after(&Reach{}, true); d != 5*time.Minute {
		t.Errorf("after ready: %s", d)
	}
	r := &Reach{}
	for i := 0; i < 59; i++ {
		r.Step(time.Second, false, false)
	}
	r.Step(time.Second, true, false)
	if d := after(r, false); d != time.Minute {
		t.Errorf("after it was up once: %s", d)
	}
	r = &Reach{}
	if r.Step(8*time.Hour, false, true) {
		t.Error("a night asleep is not our server out of reach")
	}
}

func TestVersionShape(t *testing.T) {
	for v, ok := range map[string]bool{"0.2.0": true, "0.2.0-rc1": true, "0.2.0-lab": true, "0.2.0-rc1-lab": true, "dev": false, "v0.2.0": false,
		"0.2.0-lab-rc1": false, "0.2.0-lab\n": false, "0.2": false} {
		if VersionRE.MatchString(v) != ok {
			t.Errorf("%q", v)
		}
	}
}

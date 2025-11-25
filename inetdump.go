package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

type GeoInfo struct {
	Status   string  `json:"status"`
	Message  string  `json:"message"`
	Query    string  `json:"query"`
	Reverse  string  `json:"reverse"`
	AS       string  `json:"as"`
	Org      string  `json:"org"`
	ISP      string  `json:"isp"`
	Country  string  `json:"country"`
	Region   string  `json:"regionName"`
	City     string  `json:"city"`
	ZIP      string  `json:"zip"`
	Lat      float64 `json:"lat"`
	Lon      float64 `json:"lon"`
	Timezone string  `json:"timezone"`
}

type ProcInfo struct {
	PID        int
	PPID       int
	Name       string
	StartTicks uint64
}

type ConnInfo struct {
	Proto      string
	Local      string
	Remote     string
	ProcName   string
	PID        int
	Age        time.Duration
	ParentName string
	ParentPID  int
	ParentAge  time.Duration
}

// flags (long form, short aliases handled in preprocessArgs)
var (
	flagFile        = flag.String("file", "", "File containing IPs (one per line or comma-separated)")
	flagActive      = flag.Bool("active", false, "Include IPs from current active connections (/proc scan)")
	flagPublicOnly  = flag.Bool("public-only", false, "Only show public IP results (no private summary)")
	flagPrivateOnly = flag.Bool("private-only", false, "Only show private/local IPs, no geolocation")
	flagExport      = flag.String("export", "", "Export results to CSV file")
	flagVerbose     = flag.Bool("verbose", false, "Verbose/extended output")
	flagSimple      = flag.Bool("simple", false, "Simple output (default)")
	flagParents     = flag.Bool("parents", false, "Include parent process info for active connections")

	flagDaemon     = flag.Bool("D", false, "Daemon-style mode: continuous scan every 60s")
	flagWatchEvery = flag.Int("W", 0, "Watch mode: continuous scan every N seconds (default 5)")
	flagBackground = flag.String("background", "", "Timed sampling duration (e.g. 10s, 5m); requires -export")
)

func usage() {
	fmt.Fprintf(os.Stderr, `Usage:
  %s [options] [IP[,IP...] ...]

Options:
  -f, -file FILE       File containing IPs (one per line or comma-separated)
  -a, -active          Include IPs from current active connections (/proc scan)
  -p, -public-only     Only show public IP results (no private summary)
  -L, -private-only    Only show private/local IPs, no geolocation
  -e, -export FILE     Export results to CSV file
  -v, -verbose         Verbose/extended output
  -s, -simple          Simple output (default)
  -P, -parents         Include parent process info for active connections

  -D                   Daemon-style mode: continuous scan every 60s
  -W N                 Watch mode: continuous scan every N seconds (default 5)
  -b, -background DUR  Timed sampling for DUR (e.g. 10s, 5m); requires -e

Examples:
  %[1]s --active
  %[1]s -f ips.txt
  %[1]s 1.1.1.1,8.8.8.8
  %[1]s --active -f ips.txt 1.1.1.1,8.8.8.8
  %[1]s --active --public-only -e output.csv -v
  %[1]s -D --active
  %[1]s -W 5 --active
  %[1]s -aW 5 -b 10m -e inetdump.csv
`, os.Args[0])
}

func trim(s string) string {
	return strings.TrimSpace(s)
}

func isPrivateIP(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}

	if parsed.IsLoopback() || parsed.IsLinkLocalUnicast() || parsed.IsLinkLocalMulticast() {
		return true
	}

	if v4 := parsed.To4(); v4 != nil {
		if v4[0] == 10 {
			return true
		}
		if v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31 {
			return true
		}
		if v4[0] == 192 && v4[1] == 168 {
			return true
		}
		if v4[0] == 169 && v4[1] == 254 {
			return true
		}
	}

	if parsed.To16() != nil && parsed.To4() == nil {
		lower := strings.ToLower(ip)
		if strings.HasPrefix(lower, "fc") || strings.HasPrefix(lower, "fd") {
			return true
		}
	}

	return false
}

func isPlausibleIP(ip string) bool {
	if net.ParseIP(ip) != nil {
		return true
	}
	if strings.Contains(ip, ":") && !strings.Contains(ip, " ") {
		return true
	}
	return false
}

func parseIPv4Hex(hexip string) (string, bool) {
	if len(hexip) != 8 {
		return "", false
	}
	// little-endian order in /proc/net/*
	b0, err0 := strconv.ParseUint(hexip[6:8], 16, 8)
	b1, err1 := strconv.ParseUint(hexip[4:6], 16, 8)
	b2, err2 := strconv.ParseUint(hexip[2:4], 16, 8)
	b3, err3 := strconv.ParseUint(hexip[0:2], 16, 8)
	if err0 != nil || err1 != nil || err2 != nil || err3 != nil {
		return "", false
	}
	return fmt.Sprintf("%d.%d.%d.%d", b0, b1, b2, b3), true
}

// ---------- /proc helpers ----------

var cachedClkTck float64

func getClkTck() (float64, error) {
	if cachedClkTck != 0 {
		return cachedClkTck, nil
	}
	out, err := exec.Command("getconf", "CLK_TCK").Output()
	if err == nil {
		s := strings.TrimSpace(string(out))
		v, err2 := strconv.ParseFloat(s, 64)
		if err2 == nil && v > 0 {
			cachedClkTck = v
			return cachedClkTck, nil
		}
	}
	// Fallback: common Linux default
	cachedClkTck = 100
	return cachedClkTck, nil
}

func readUptime() (float64, error) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, fmt.Errorf("unexpected /proc/uptime format")
	}
	return strconv.ParseFloat(fields[0], 64)
}

func loadProcInodes() (map[uint64]ProcInfo, map[int]ProcInfo, error) {
	result := make(map[uint64]ProcInfo)
	pidIndex := make(map[int]ProcInfo)

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return result, pidIndex, err
	}

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pidStr := e.Name()
		pid, err := strconv.Atoi(pidStr)
		if err != nil {
			continue
		}

		// process name
		name := ""
		if b, err := os.ReadFile("/proc/" + pidStr + "/comm"); err == nil {
			name = strings.TrimSpace(string(b))
		}

		// starttime ticks and ppid from /proc/<pid>/stat
		statBytes, err := os.ReadFile("/proc/" + pidStr + "/stat")
		if err != nil {
			continue
		}
		line := string(statBytes)
		closeIdx := strings.LastIndex(line, ")")
		if closeIdx == -1 {
			continue
		}
		after := strings.TrimSpace(line[closeIdx+1:])
		parts := strings.Fields(after)
		// parts[0] = state, parts[1] = ppid, ... starttime is still at index 19 here
		if len(parts) < 20 {
			continue
		}
		ppid := 0
		if ppidVal, err := strconv.Atoi(parts[1]); err == nil {
			ppid = ppidVal
		}
		startTicksStr := parts[19]
		startTicks, err := strconv.ParseUint(startTicksStr, 10, 64)
		if err != nil {
			continue
		}

		pinfo := ProcInfo{
			PID:        pid,
			PPID:       ppid,
			Name:       name,
			StartTicks: startTicks,
		}
		pidIndex[pid] = pinfo

		fdEntries, err := os.ReadDir("/proc/" + pidStr + "/fd")
		if err != nil {
			continue
		}
		for _, fd := range fdEntries {
			link, err := os.Readlink("/proc/" + pidStr + "/fd/" + fd.Name())
			if err != nil {
				continue
			}
			// socket:[12345]
			if !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
				continue
			}
			inodeStr := link[len("socket:[") : len(link)-1]
			inode, err := strconv.ParseUint(inodeStr, 10, 64)
			if err != nil {
				continue
			}
			if _, exists := result[inode]; !exists {
				result[inode] = pinfo
			}
		}
	}

	return result, pidIndex, nil
}

// scan a single /proc/net file (tcp, udp, etc.)
func scanNetFile(path string, proto string, procByInode map[uint64]ProcInfo, pidIndex map[int]ProcInfo, uptimeSec float64, clkTck float64, connMap map[string][]ConnInfo, seenIPs map[string]struct{}) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if first {
			// header line
			first = false
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}

		localRaw := fields[1]
		remRaw := fields[2]
		stateHex := fields[3]
		inodeStr := fields[9]

		// tcp: only care about established (0x01)
		if proto == "TCP" && stateHex != "01" {
			continue
		}

		lParts := strings.Split(localRaw, ":")
		rParts := strings.Split(remRaw, ":")
		if len(lParts) != 2 || len(rParts) != 2 {
			continue
		}
		lIPHex, lPortHex := lParts[0], lParts[1]
		rIPHex, rPortHex := rParts[0], rParts[1]

		// only IPv4 for now
		if len(lIPHex) != 8 || len(rIPHex) != 8 {
			continue
		}

		localIP, ok1 := parseIPv4Hex(lIPHex)
		remoteIP, ok2 := parseIPv4Hex(rIPHex)
		if !ok1 || !ok2 {
			continue
		}

		localPort, err1 := strconv.ParseUint(lPortHex, 16, 16)
		remotePort, err2 := strconv.ParseUint(rPortHex, 16, 16)
		if err1 != nil || err2 != nil {
			continue
		}

		if remoteIP == "0.0.0.0" || remotePort == 0 {
			continue
		}

		inode, err := strconv.ParseUint(inodeStr, 10, 64)
		if err != nil {
			continue
		}

		var procName string
		var pid int
		var age time.Duration
		var parentName string
		var parentPID int
		var parentAge time.Duration

		if pinfo, ok := procByInode[inode]; ok {
			procName = pinfo.Name
			pid = pinfo.PID
			startSec := float64(pinfo.StartTicks) / clkTck
			ageSec := uptimeSec - startSec
			if ageSec < 0 {
				ageSec = 0
			}
			age = time.Duration(ageSec * float64(time.Second))

			if pinfo.PPID > 0 {
				if parent, ok := pidIndex[pinfo.PPID]; ok {
					parentName = parent.Name
					parentPID = parent.PID
					pStartSec := float64(parent.StartTicks) / clkTck
					pAgeSec := uptimeSec - pStartSec
					if pAgeSec < 0 {
						pAgeSec = 0
					}
					parentAge = time.Duration(pAgeSec * float64(time.Second))
				}
			}
		}

		ci := ConnInfo{
			Proto:      proto,
			Local:      fmt.Sprintf("%s:%d", localIP, localPort),
			Remote:     fmt.Sprintf("%s:%d", remoteIP, remotePort),
			ProcName:   procName,
			PID:        pid,
			Age:        age,
			ParentName: parentName,
			ParentPID:  parentPID,
			ParentAge:  parentAge,
		}

		connMap[remoteIP] = append(connMap[remoteIP], ci)
		seenIPs[remoteIP] = struct{}{}
	}
}

// build connection map: remoteIP -> []ConnInfo
func getActiveConnectionsFromProc() ([]string, map[string][]ConnInfo, error) {
	uptimeSec, err := readUptime()
	if err != nil {
		return nil, nil, err
	}
	clkTck, err := getClkTck()
	if err != nil {
		return nil, nil, err
	}

	procByInode, pidIndex, err := loadProcInodes()
	if err != nil {
		return nil, nil, err
	}

	connMap := make(map[string][]ConnInfo)
	seenIPs := make(map[string]struct{})

	scanNetFile("/proc/net/tcp", "TCP", procByInode, pidIndex, uptimeSec, clkTck, connMap, seenIPs)
	scanNetFile("/proc/net/tcp6", "TCP", procByInode, pidIndex, uptimeSec, clkTck, connMap, seenIPs)
	scanNetFile("/proc/net/udp", "UDP", procByInode, pidIndex, uptimeSec, clkTck, connMap, seenIPs)
	scanNetFile("/proc/net/udp6", "UDP", procByInode, pidIndex, uptimeSec, clkTck, connMap, seenIPs)

	var ips []string
	for ip := range seenIPs {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return ips, connMap, nil
}

func geoLookup(ip string) (*GeoInfo, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	url := "http://ip-api.com/json/" + ip + "?fields=status,message,query,reverse,as,org,isp,country,regionName,city,zip,lat,lon,timezone"
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var gi GeoInfo
	if err := json.NewDecoder(resp.Body).Decode(&gi); err != nil {
		return nil, err
	}
	return &gi, nil
}

func formatAge(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	seconds := int64(d.Seconds())
	h := seconds / 3600
	m := (seconds % 3600) / 60
	s := seconds % 60
	var parts []string
	if h > 0 {
		parts = append(parts, fmt.Sprintf("%dh", h))
	}
	if m > 0 {
		parts = append(parts, fmt.Sprintf("%dm", m))
	}
	if s > 0 || len(parts) == 0 {
		parts = append(parts, fmt.Sprintf("%ds", s))
	}
	return strings.Join(parts, "")
}

// ---------- output helpers (for quiet modes) ----------

func outPrintf(quiet bool, format string, a ...interface{}) {
	if !quiet {
		fmt.Printf(format, a...)
	}
}

func outPrintln(quiet bool, a ...interface{}) {
	if !quiet {
		fmt.Println(a...)
	}
}

// ---------- arg preprocessing (short flags + order-agnostic, supports -avp) ----------

func mapFlag(arg string) (mapped string, takesValue bool) {
	if !strings.HasPrefix(arg, "-") || arg == "-" || arg == "--" {
		return arg, false
	}
	name := strings.TrimLeft(arg, "-")
	switch name {
	case "v", "V":
		return "-verbose", false
	case "a":
		return "-active", false
	case "f":
		return "-file", true
	case "e":
		return "-export", true
	case "p":
		return "-public-only", false
	case "L":
		return "-private-only", false
	case "P":
		return "-parents", false
	case "s":
		return "-simple", false
	case "D":
		return "-D", false
	case "W":
		return "-W", true
	case "b":
		return "-background", true
	default:
		// long forms: treat as-is, mark value flags where needed
		switch name {
		case "file", "export", "background":
			return "-" + name, true
		}
		return arg, false
	}
}

func preprocessArgs() {
	raw := os.Args[1:]
	var flagsPart []string
	var positional []string

	for i := 0; i < len(raw); i++ {
		arg := raw[i]

		// long flags or "--"
		if strings.HasPrefix(arg, "--") {
			if arg == "--" {
				positional = append(positional, raw[i+1:]...)
				break
			}
			mapped, takesVal := mapFlag(arg)
			flagsPart = append(flagsPart, mapped)
			if takesVal && i+1 < len(raw) {
				flagsPart = append(flagsPart, raw[i+1])
				i++
			}
			continue
		}

		// short flags / clusters: -a, -v, -avp, etc.
		if strings.HasPrefix(arg, "-") && arg != "-" {
			if len(arg) > 2 {
				// cluster like -avp
				cluster := arg[1:]
				for _, ch := range cluster {
					sub := "-" + string(ch)
					mapped, takesVal := mapFlag(sub)
					flagsPart = append(flagsPart, mapped)
					if takesVal {
						if i+1 < len(raw) {
							flagsPart = append(flagsPart, raw[i+1])
							i++
						}
						break
					}
				}
			} else {
				mapped, takesVal := mapFlag(arg)
				flagsPart = append(flagsPart, mapped)
				if takesVal && i+1 < len(raw) {
					flagsPart = append(flagsPart, raw[i+1])
					i++
				}
			}
			continue
		}

		// positional
		positional = append(positional, arg)
	}

	os.Args = append([]string{os.Args[0]}, append(flagsPart, positional...)...)
}

// ---------- core run ----------

func runOnce(csvW *csv.Writer, quiet bool, skipPrivateCSV bool) bool {
	allIPs := []string{}
	var connMap map[string][]ConnInfo
	csvTs := time.Now().Format(time.RFC3339)

	// From file
	if *flagFile != "" {
		f, err := os.Open(*flagFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[-] Failed to open file: %v\n", err)
			return false
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := sc.Text()
			parts := strings.Split(line, ",")
			for _, p := range parts {
				val := trim(p)
				if val != "" {
					allIPs = append(allIPs, val)
				}
			}
		}
		f.Close()
		if err := sc.Err(); err != nil {
			fmt.Fprintf(os.Stderr, "[-] Error reading file: %v\n", err)
			return false
		}
	}

	// From positional args (comma-separated)
	if flag.NArg() > 0 {
		joined := strings.Join(flag.Args(), ",")
		parts := strings.Split(joined, ",")
		for _, p := range parts {
			val := trim(p)
			if val != "" {
				allIPs = append(allIPs, val)
			}
		}
	}

	// Active connections via /proc
	if *flagActive {
		ips, cm, err := getActiveConnectionsFromProc()
		if err != nil {
			fmt.Fprintf(os.Stderr, "[-] Active connection scan failed: %v\n", err)
		} else {
			outPrintf(quiet, "[+] Found %d active remote IPs\n", len(ips))
			allIPs = append(allIPs, ips...)
			connMap = cm
		}
	}

	if len(allIPs) == 0 {
		outPrintln(quiet, "No IPs to process.")
		outPrintln(quiet, "")
		if !quiet {
			usage()
		}
		return true
	}

	// Dedup + classify
	seenPriv := make(map[string]struct{})
	seenPub := make(map[string]struct{})
	var privIPs, pubIPs []string

	for _, ip := range allIPs {
		ip = trim(ip)
		if ip == "" {
			continue
		}
		if !isPlausibleIP(ip) {
			outPrintf(quiet, "[!] Skipping non-IP value: %s\n", ip)
			continue
		}
		if isPrivateIP(ip) {
			if _, ok := seenPriv[ip]; !ok {
				seenPriv[ip] = struct{}{}
				privIPs = append(privIPs, ip)
			}
		} else {
			if _, ok := seenPub[ip]; !ok {
				seenPub[ip] = struct{}{}
				pubIPs = append(pubIPs, ip)
			}
		}
	}

	sort.Strings(privIPs)
	sort.Strings(pubIPs)

	// Private output
	if !*flagPublicOnly && len(privIPs) > 0 {
		outPrintln(quiet, "[+] Private/local IPs (not geolocated):")
		for _, ip := range privIPs {
			outPrintf(quiet, "   - %s\n", ip)
			if csvW != nil && !skipPrivateCSV {
				_ = csvW.Write([]string{csvTs, ip, "private", "", "", "", "", "", "", "", "", "", "", ""})
			}
		}
		outPrintln(quiet, "")
	}

	if *flagPrivateOnly {
		return true
	}

	if len(pubIPs) == 0 {
		outPrintln(quiet, "No external IPs to geolocate.")
		return true
	}

	for _, ip := range pubIPs {
		gi, err := geoLookup(ip)
		if err != nil || gi == nil || gi.Status != "success" {
			if gi != nil && gi.Message != "" {
				outPrintf(quiet, "[!] %s: lookup failed: %s\n", ip, gi.Message)
			} else if err != nil {
				outPrintf(quiet, "[!] %s: lookup error: %v\n", ip, err)
			} else {
				outPrintf(quiet, "[!] %s: lookup failed\n", ip)
			}
			outPrintln(quiet, "----------------------------------------")
			continue
		}

		keyIP := gi.Query
		if keyIP == "" {
			keyIP = ip
		}

		if *flagVerbose {
			outPrintf(quiet, "IP:        %s\n", keyIP)
			outPrintln(quiet, "Type:      PUBLIC")
			if gi.Reverse != "" && gi.Reverse != "null" {
				outPrintf(quiet, "Reverse:   %s\n", gi.Reverse)
			}
			if gi.AS != "" && gi.AS != "null" {
				outPrintf(quiet, "ASN:       %s\n", gi.AS)
			}
			if gi.Org != "" && gi.Org != "null" {
				outPrintf(quiet, "Org:       %s\n", gi.Org)
			}
			if gi.ISP != "" && gi.ISP != "null" && gi.ISP != gi.Org {
				outPrintf(quiet, "ISP:       %s\n", gi.ISP)
			}
			locParts := []string{}
			if gi.City != "" && gi.City != "null" {
				locParts = append(locParts, gi.City)
			}
			if gi.Region != "" && gi.Region != "null" {
				locParts = append(locParts, gi.Region)
			}
			if gi.Country != "" && gi.Country != "null" {
				locParts = append(locParts, gi.Country)
			}
			if len(locParts) > 0 {
				outPrintf(quiet, "Location:  %s\n", strings.Join(locParts, ", "))
			}
			if gi.ZIP != "" && gi.ZIP != "null" {
				outPrintf(quiet, "Postcode:  %s\n", gi.ZIP)
			}
			if gi.Lat != 0 || gi.Lon != 0 {
				outPrintf(quiet, "Coords:    %.6f, %.6f\n", gi.Lat, gi.Lon)
			}
			if gi.Timezone != "" && gi.Timezone != "null" {
				outPrintf(quiet, "Timezone:  %s\n", gi.Timezone)
			}
		} else {
			outPrintf(quiet, "IP:        %s\n", keyIP)
			outPrintln(quiet, "Type:      PUBLIC")
			locParts := []string{}
			if gi.City != "" && gi.City != "null" {
				locParts = append(locParts, gi.City)
			}
			if gi.Country != "" && gi.Country != "null" {
				locParts = append(locParts, gi.Country)
			}
			if len(locParts) > 0 {
				outPrintf(quiet, "Location:  %s\n", strings.Join(locParts, ", "))
			}
			if gi.Org != "" && gi.Org != "null" {
				outPrintf(quiet, "Org:       %s\n", gi.Org)
			}
			if gi.AS != "" && gi.AS != "null" {
				outPrintf(quiet, "ASN:       %s\n", gi.AS)
			}
		}

		// Connection info (from /proc) if -active
		if *flagActive && connMap != nil {
			if conns, ok := connMap[keyIP]; ok && len(conns) > 0 {
				outPrintln(quiet, "Connections:")
				for _, c := range conns {
					line := fmt.Sprintf("  - %s %s -> %s", c.Proto, c.Local, c.Remote)
					if c.ProcName != "" || c.PID != 0 {
						line += fmt.Sprintf(" (proc=%s, pid=%d", fallbackStr(c.ProcName, "?"), c.PID)
						if c.Age > 0 {
							line += fmt.Sprintf(", age=%s", formatAge(c.Age))
						}
						line += ")"
					}
					outPrintln(quiet, line)
					if *flagParents && (c.ParentName != "" || c.ParentPID != 0) {
						parentLine := fmt.Sprintf("      parent: %s (ppid=%d", fallbackStr(c.ParentName, "?"), c.ParentPID)
						if c.ParentAge > 0 {
							parentLine += fmt.Sprintf(", age=%s", formatAge(c.ParentAge))
						}
						parentLine += ")"
						outPrintln(quiet, parentLine)
					}
				}
			}
		}

		outPrintln(quiet, "----------------------------------------")

		if csvW != nil {
			_ = csvW.Write([]string{
				csvTs,
				keyIP, "public",
				nullToEmpty(gi.Reverse),
				nullToEmpty(gi.AS),
				nullToEmpty(gi.Org),
				nullToEmpty(gi.ISP),
				nullToEmpty(gi.Country),
				nullToEmpty(gi.Region),
				nullToEmpty(gi.City),
				nullToEmpty(gi.ZIP),
				fmt.Sprintf("%v", gi.Lat),
				fmt.Sprintf("%v", gi.Lon),
				nullToEmpty(gi.Timezone),
			})
		}
	}

	return true
}

func fallbackStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func nullToEmpty(s string) string {
	if s == "null" {
		return ""
	}
	return s
}

func parseDurationOrSeconds(s string) (time.Duration, error) {
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	// if it has any letters, treat as full duration string
	hasLetter := false
	for _, ch := range s {
		if (ch < '0' || ch > '9') && ch != '.' {
			hasLetter = true
			break
		}
	}
	if hasLetter {
		return time.ParseDuration(s)
	}
	// plain number = seconds
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, err
	}
	return time.Duration(v * float64(time.Second)), nil
}

func clearScreen() {
	fmt.Print("[2J[H")
}

// ---------- main ----------

func main() {
	flag.Usage = usage
	preprocessArgs()
	flag.Parse()

	if *flagPublicOnly && *flagPrivateOnly {
		fmt.Fprintln(os.Stderr, "[-] -public-only and -private-only are mutually exclusive")
		os.Exit(1)
	}

	backgroundMode := *flagBackground != ""

	if backgroundMode && *flagExport == "" {
		fmt.Fprintln(os.Stderr, "[-] -background requires -export FILE")
		os.Exit(1)
	}

	if backgroundMode && *flagDaemon {
		fmt.Fprintln(os.Stderr, "[-] -background and -D are mutually exclusive")
		os.Exit(1)
	}

	continuous := *flagDaemon || *flagWatchEvery != 0 || backgroundMode

	if continuous && *flagExport != "" && !backgroundMode {
		fmt.Fprintln(os.Stderr, "[-] -export cannot be used with -D or -W alone; use -b/-background for timed sampling with export.")
		os.Exit(1)
	}

	if *flagDaemon && *flagWatchEvery != 0 {
		fmt.Fprintln(os.Stderr, "[-] -D and -W are mutually exclusive.")
		os.Exit(1)
	}

	// CSV setup (file open + header; runOnce only writes rows)
	var csvW *csv.Writer
	var exportFile *os.File
	if *flagExport != "" {
		var err error
		if backgroundMode {
			exportFile, err = os.OpenFile(*flagExport, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[-] Failed to open export file: %v\n", err)
				os.Exit(1)
			}
			info, err := exportFile.Stat()
			if err != nil {
				fmt.Fprintf(os.Stderr, "[-] Failed to stat export file: %v\n", err)
				os.Exit(1)
			}
			csvW = csv.NewWriter(exportFile)
			if info.Size() == 0 {
				_ = csvW.Write([]string{
					"timestamp", "ip", "type", "reverse", "asn", "org", "isp",
					"country", "region", "city", "zip", "lat", "lon", "timezone",
				})
				csvW.Flush()
			}
		} else if !continuous {
			exportFile, err = os.Create(*flagExport)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[-] Failed to create export file: %v\n", err)
				os.Exit(1)
			}
			csvW = csv.NewWriter(exportFile)
			_ = csvW.Write([]string{
				"timestamp", "ip", "type", "reverse", "asn", "org", "isp",
				"country", "region", "city", "zip", "lat", "lon", "timezone",
			})
			csvW.Flush()
		}
	}
	if exportFile != nil {
		defer exportFile.Close()
	}

	if !continuous {
		ok := runOnce(csvW, false, false)
		if csvW != nil {
			csvW.Flush()
		}
		if !ok {
			os.Exit(1)
		}
		return
	}

	// Timed background-ish mode (duration-limited). For real background, use '&'.
	if backgroundMode {
		dur, err := parseDurationOrSeconds(*flagBackground)
		if err != nil || dur <= 0 {
			fmt.Fprintf(os.Stderr, "[-] Invalid -background duration: %s\n", *flagBackground)
			os.Exit(1)
		}
		interval := 5 * time.Second
		if *flagWatchEvery > 0 {
			interval = time.Duration(*flagWatchEvery) * time.Second
		}
		deadline := time.Now().Add(dur)

		for {
			ok := runOnce(csvW, true, true)
			if csvW != nil {
				csvW.Flush()
			}
			if !ok {
				// still sleep & try until deadline
			}
			if time.Now().After(deadline) {
				break
			}
			time.Sleep(interval)
		}
		return
	}

	// non-background continuous (D / W): no export
	interval := 60 * time.Second
	if *flagWatchEvery != 0 {
		if *flagWatchEvery < 0 {
			fmt.Fprintln(os.Stderr, "[-] -W must be >= 0")
			os.Exit(1)
		}
		if *flagWatchEvery == 0 {
			interval = 5 * time.Second
		} else {
			interval = time.Duration(*flagWatchEvery) * time.Second
		}
	}

	for {
		clearScreen()
		ts := time.Now().Format(time.RFC3339)
		fmt.Printf("=== inetdump snapshot @ %s ===\n", ts)
		ok := runOnce(nil, false, false)
		if !ok {
			fmt.Println("[!] Snapshot run failed.")
		}
		fmt.Println()
		time.Sleep(interval)
	}
}

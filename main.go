package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
)

func checkDomain(domain string) {
	var (
		hasMx       bool
		hasSPF      bool
		hasDMARC    bool
		spfRecord   string
		dmarcRecord string
	)

	mxRecords, err := net.LookupMX(domain)

	hasMx = false
	if err != nil {
		fmt.Printf("%s: Error looking up MX records: %v\n", domain, err)
		return
	}
	if len(mxRecords) > 0 {
		hasMx = true
	}

	spfRecords, err := net.LookupTXT(domain)
	if err != nil {
		fmt.Printf("%s: Error looking up SPF records: %v\n", domain, err)
		return
	}
	for _, record := range spfRecords {
		if len(record) > 0 && record[0] == 'v' && record[1] == '=' && record[2] == 's' && record[3] == 'p' && record[4] == 'f' {
			hasSPF = true
			spfRecord = record
			break
		}
	}

	dmarcRecords, err := net.LookupTXT("_dmarc." + domain)
	if err != nil {
		fmt.Printf("%s: Error looking up DMARC records: %v\n", domain, err)
		return
	}
	for _, record := range dmarcRecords {
		if len(record) > 0 && record[0] == 'v' && record[1] == '=' && record[2] == 'd' && record[3] == 'm' && record[4] == 'a' && record[5] == 'r' && record[6] == 'c' {
			hasDMARC = true
			dmarcRecord = record
			break
		}
	}

	fmt.Printf("%s: hasMx=%t hasSPF=%t hasDMARC=%t spfRecord=%s dmarcRecord=%s\n", domain, hasMx, hasSPF, hasDMARC, spfRecord, dmarcRecord)
}

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		domain := scanner.Text()
		checkDomain(domain)
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "reading standard input:", err)
	}
}

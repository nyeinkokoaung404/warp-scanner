package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"slices"

	"github.com/schollz/progressbar/v3"
)

var httpClient *http.Client

func initHttpClient(preferIPv6 bool) {
	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
	}

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: 3 * time.Second,
			}
			return d.DialContext(ctx, "udp", "8.8.8.8:53")
		},
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}

			ips, err := resolver.LookupIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}

			var lastErr error
			for _, ip := range ips {
				if preferIPv6 == (ip.To4() == nil) {
					conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
					if err == nil {
						return conn, nil
					}
					lastErr = err
				}
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, fmt.Errorf("no suitable IP found for %s", host)
		},
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
	}

	httpClient = &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
	}
}

func testTargetURLForIP(ip net.IP) string {
	return "http://" + net.JoinHostPort(ip.String(), "80") + "/generate_204"
}

func resolveTestTarget() (targetURL, hostHeader string) {
	const host = "www.gstatic.com"
	wantIPv6 := scanConfig.Ipv6Mode && !scanConfig.Ipv4Mode
	var candidates []net.IP
	candidates = append(candidates, plainDNSLookup(host)...)
	if len(candidates) == 0 {
		network := "ip4"
		if wantIPv6 {
			network = "ip6"
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		found, err := net.DefaultResolver.LookupIP(ctx, network, host)
		cancel()
		if err == nil {
			candidates = append(candidates, found...)
		}
	}
	for _, ip := range candidates {
		if wantIPv6 == (ip.To4() == nil) {
			successMessage(fmt.Sprintf("Test target resolved: %s -> %s", host, ip.String()))
			return testTargetURLForIP(ip), host
		}
	}
	log.Printf("Warning: could not resolve %s, testing by hostname", host)
	return "http://" + host + "/generate_204", host
}

func checkNetworkStats(preferIPv6 bool) {
	fmt.Printf("\n%s Determining network quality to adjust scan options...\n\n", prompt)
	const (
		testTargetURL     = "http://www.google.com/generate_204"
		initialTestCount  = 100
		goodLatencyMs     = 50
		moderateLatencyMs = 100
		poorLatencyMs     = 200
		acceptableLoss    = 5.0
		highLoss          = 10.0
		moderateJitterMs  = 5.0
		highJitterMs      = 10.0
		maxConcurrency    = 5
	)

	var (
		totalLatency       int64
		successCount       int
		wg                 sync.WaitGroup
		latencyResults     = make(chan int64, initialTestCount)
		concurrencyLimiter = make(chan struct{}, maxConcurrency)
	)

	networkMode := "IPv4"
	if preferIPv6 {
		networkMode = "IPv6"
	}
	desc := fmt.Sprintf("Testing %s network...", networkMode)
	bar := progressbar.NewOptions(initialTestCount,
		progressbar.OptionShowBytes(false),
		progressbar.OptionEnableColorCodes(true),
		progressbar.OptionSetPredictTime(false),
		progressbar.OptionFullWidth(),
		progressbar.OptionSetDescription(desc),
		progressbar.OptionSetTheme(progressbar.Theme{
			Saucer:        "[green]#[reset]",
			SaucerPadding: " ",
			BarStart:      "[",
			BarEnd:        "]",
		}),
	)

	initHttpClient(preferIPv6)
	for range initialTestCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			concurrencyLimiter <- struct{}{}
			defer func() { <-concurrencyLimiter }()
			start := time.Now()
			resp, err := httpClient.Head(testTargetURL)
			bar.Add(1)
			latency := time.Since(start).Milliseconds()
			if err == nil && resp.StatusCode == http.StatusNoContent {
				if resp.Body != nil {
					resp.Body.Close()
				}
				latencyResults <- latency
			} else {
				if resp != nil && resp.Body != nil {
					resp.Body.Close()
				}
				latencyResults <- -1
			}
		}()
	}

	wg.Wait()
	close(latencyResults)
	fmt.Println()

	successfulLatencies := make([]int64, 0, successCount)
	for res := range latencyResults {
		if res >= 0 {
			successCount++
			totalLatency += res
			successfulLatencies = append(successfulLatencies, res)
		}
	}

	if successCount == 0 {
		failMessage("Initial network quality test failed. Could not reach test server.")
		fmt.Printf("\n%s Fallback to default scan settings.\n", prompt)
		return
	}

	slices.Sort(successfulLatencies)
	medianLatency := successfulLatencies[len(successfulLatencies)/2]
	lossRate := float64(initialTestCount-successCount) / float64(initialTestCount) * 100
	var avgJitter float64

	if successCount > 1 {
		var totalJitter int64
		for i := 0; i < len(successfulLatencies)-1; i++ {
			diff := successfulLatencies[i+1] - successfulLatencies[i]
			if diff < 0 {
				diff = -diff
			}
			totalJitter += diff
		}
		avgJitter = float64(totalJitter) / float64(successCount-1)
		fmt.Printf("\n%s Avg Latency: %dms | Jitter: %.1fms | Loss: %.1f%%\n", prompt, medianLatency, avgJitter, lossRate)
	} else {
		fmt.Printf("\n%s Avg Latency: %dms | Jitter not calculated (unsuccessful tests) | Loss: %.1f%%\n", prompt, medianLatency, lossRate)
	}

	if medianLatency >= int64(poorLatencyMs) || lossRate >= highLoss || (successCount > 1 && avgJitter >= highJitterMs) {
		if preferIPv6 {
			scanConfig.IPv6Retries = 7
		} else {
			scanConfig.IPv4Retries = 7
		}
		successMessage("Network appears slow/unstable.")
	} else if medianLatency >= int64(moderateLatencyMs) || lossRate >= acceptableLoss || (successCount > 1 && avgJitter >= moderateJitterMs) {
		if preferIPv6 {
			scanConfig.IPv6Retries = 5
		} else {
			scanConfig.IPv4Retries = 5
		}
		successMessage("Network is moderate or some packet loss detected.")
	} else {
		successMessage("Network quality seems good. Using default scan settings.")
	}
}

func scanEndpoints() ([]ScanResult, error) {
	testTargetURL, testTargetHost := resolveTestTarget()

	err := createXrayConfig()
	if err != nil {
		return nil, err
	}

	cmd, err := runXrayCore()
	if err != nil {
		log.Print(err)
		return nil, err
	}

	var wg sync.WaitGroup
	results := make(chan ScanResult, len(scanConfig.Endpoints))
	transports := make([]*http.Transport, len(scanConfig.Endpoints))
	semaphore := make(chan struct{}, 40)

	for i, endpoint := range scanConfig.Endpoints {
		wg.Add(1)
		go func(endpoint string, portIdx int) {
			defer wg.Done()
			semaphore <- struct{}{}
			defer func() { <-semaphore }()
			proxyURL := must(url.Parse(fmt.Sprintf("http://127.0.0.1:%d", 1080+portIdx)))
			transport := &http.Transport{
				Proxy:             http.ProxyURL(proxyURL),
				DisableKeepAlives: true,
			}
			defer transport.CloseIdleConnections()
			transports[portIdx] = transport

			currentRetries := scanConfig.IPv4Retries
			if scanConfig.Ipv6Mode && !scanConfig.Ipv4Mode ||
				scanConfig.Ipv4Mode && scanConfig.Ipv6Mode && portIdx >= len(scanConfig.Endpoints)/2 {
				currentRetries = scanConfig.IPv6Retries
			}

			var successCount int
			var totalLatency int64

			var innerWg sync.WaitGroup
			latencies := make(chan int64, currentRetries)
			failures := make(chan string, currentRetries)

			for t := range currentRetries {
				innerWg.Add(1)
				go func(delay int) {
					defer innerWg.Done()
					time.Sleep(time.Duration(delay) * time.Millisecond)
					client := &http.Client{
						Timeout:   5 * time.Second,
						Transport: transport,
					}

					req, err := http.NewRequest("HEAD", testTargetURL, nil)
					if err != nil {
						failures <- err.Error()
						latencies <- -1
						return
					}
					req.Host = testTargetHost

					start := time.Now()
					resp, err := client.Do(req)
					latency := time.Since(start).Milliseconds()
					if err != nil {
						failures <- err.Error()
						latencies <- -1
						return
					}
					if resp.Body != nil {
						resp.Body.Close()
					}
					if resp.StatusCode == 204 {
						latencies <- latency
					} else {
						failures <- fmt.Sprintf("HTTP %d", resp.StatusCode)
						latencies <- -1
					}
				}(t * scanConfig.RetryStaggeringMs)
			}
			innerWg.Wait()
			close(latencies)
			close(failures)

			for l := range latencies {
				if l >= 0 {
					successCount++
					totalLatency += l
				}
			}

			if successCount == 0 {
				lastErr := ""
				for e := range failures {
					lastErr = e
				}
				log.Printf("[%d] %s -> %s (%s)\n", portIdx+1, fmtStr(endpoint, ORANGE, false), fmtStr("Failed", RED, true), lastErr)
			} else {
				avgLatency := totalLatency / int64(successCount)
				lossRate := float64(currentRetries-successCount) / float64(currentRetries) * 100
				results <- ScanResult{Endpoint: endpoint, Loss: lossRate, Latency: avgLatency}
				log.Printf("[%d] %s -> %s - %s %.1f %% - %s %d ms\n",
					portIdx+1,
					fmtStr(endpoint, ORANGE, false),
					fmtStr("Success", GREEN, true),
					fmtStr("Loss rate:", "", true),
					lossRate,
					fmtStr("Avg. Latency:", "", true),
					avgLatency,
				)
			}
		}(endpoint, i)
	}
	wg.Wait()
	close(results)

	var allResults []ScanResult
	for r := range results {
		allResults = append(allResults, r)
	}

	_ = cmd.Process.Kill()
	cmd.Wait()
	_ = removeXrayConfig()

	return allResults, nil
}

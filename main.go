package main

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aquasecurity/libbpfgo"
	"github.com/fatih/color"
	"gopkg.in/yaml.v3"
)

/*
#include <stdint.h>

struct event {
    uint32_t pid;
    uint32_t tgid;
    uint64_t cgroup_id;
    char comm[16];
    uint32_t saddr;
    uint32_t daddr;
    uint16_t sport;
    uint16_t dport;
    uint8_t is_accept;
};
*/
import "C"

type PodInfo struct {
	Name      string
	Namespace string
	PodUID    string
}

type ContainerInfo struct {
	ContainerID string
	Pod         *PodInfo
	CgroupPath  string
}

type TcpEvent struct {
	Pid         uint32
	Tgid        uint32
	CgroupId    uint64
	Comm        string
	Saddr       net.IP
	Daddr       net.IP
	Sport       uint16
	Dport       uint16
	IsAccept    bool
	ContainerID string
	PodName     string
	Namespace   string
}

type KubeletPodList struct {
	Items []KubeletPod `json:"items"`
}

type KubeletPod struct {
	Metadata KubeletPodMetadata `json:"metadata"`
	Status   KubeletPodStatus   `json:"status"`
}

type KubeletPodMetadata struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	UID       string            `json:"uid"`
	Labels    map[string]string `json:"labels"`
}

type KubeletPodStatus struct {
	ContainerStatuses []KubeletContainerStatus `json:"containerStatuses"`
	PodIP             string                   `json:"podIP"`
}

type KubeletContainerStatus struct {
	Name        string `json:"name"`
	ContainerID string `json:"containerID"`
}

type NetworkPolicy struct {
	Version string   `yaml:"version"`
	Policies []Policy `yaml:"policies"`
}

type Policy struct {
	Name        string     `yaml:"name"`
	Description string     `yaml:"description"`
	Action      string     `yaml:"action"`
	Severity    string     `yaml:"severity"`
	Source      PolicyPeer `yaml:"source"`
	Destination PolicyPeer `yaml:"destination"`
}

type PolicyPeer struct {
	PodNames  []string `yaml:"podNames"`
	Namespaces []string `yaml:"namespaces"`
	Labels     map[string]string `yaml:"labels"`
	Ports      []uint16 `yaml:"ports"`
	CIDRs      []string `yaml:"cidrs"`
}

type PolicyViolation struct {
	Policy   *Policy
	Event    *TcpEvent
	Violation string
}

var (
	containerIDRegex = regexp.MustCompile(`([0-9a-f]{64})`)
	podUIDRegex      = regexp.MustCompile(`pod([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`)
	cgroupCache      = make(map[uint64]*ContainerInfo)
	cacheMutex       sync.RWMutex
	kubeletClient    *http.Client

	podCache        *KubeletPodList
	podCacheTime    time.Time
	podCacheMutex   sync.RWMutex
	podCacheTTL     = 30 * time.Second

	networkPolicy *NetworkPolicy
	policyFile    string
)

func init() {
	kubeletClient = &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
}

func loadPolicy(path string) error {
	if path == "" {
		return nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read policy file: %w", err)
	}

	var policy NetworkPolicy
	if err := yaml.Unmarshal(data, &policy); err != nil {
		return fmt.Errorf("failed to parse policy file: %w", err)
	}

	networkPolicy = &policy
	log.Printf("Loaded %d network policies from %s", len(policy.Policies), path)
	return nil
}

func checkPolicy(event *TcpEvent) *PolicyViolation {
	if networkPolicy == nil {
		return nil
	}

	for i := range networkPolicy.Policies {
		policy := &networkPolicy.Policies[i]
		if policy.Action != "deny" {
			continue
		}

		if matchesSource(policy.Source, event) && matchesDestination(policy.Destination, event) {
			return &PolicyViolation{
				Policy:    policy,
				Event:     event,
				Violation: fmt.Sprintf("Policy '%s' violated: %s", policy.Name, policy.Description),
			}
		}
	}

	return nil
}

func matchesSource(peer PolicyPeer, event *TcpEvent) bool {
	if len(peer.PodNames) > 0 {
		matched := false
		for _, name := range peer.PodNames {
			if event.PodName == name {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if len(peer.Namespaces) > 0 {
		matched := false
		for _, ns := range peer.Namespaces {
			if event.Namespace == ns {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if len(peer.Ports) > 0 {
		matched := false
		for _, port := range peer.Ports {
			if event.Sport == port {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if len(peer.CIDRs) > 0 {
		matched := false
		for _, cidr := range peer.CIDRs {
			if ipInCIDR(event.Saddr, cidr) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if len(peer.Labels) > 0 {
		pod := findPodByName(event.PodName, event.Namespace)
		if pod == nil {
			return false
		}
		for k, v := range peer.Labels {
			if pod.Metadata.Labels[k] != v {
				return false
			}
		}
	}

	return true
}

func matchesDestination(peer PolicyPeer, event *TcpEvent) bool {
	if len(peer.PodNames) > 0 {
		matched := false
		for _, name := range peer.PodNames {
			destPod := findPodByIP(event.Daddr)
			if destPod != nil && destPod.Metadata.Name == name {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if len(peer.Namespaces) > 0 {
		matched := false
		for _, ns := range peer.Namespaces {
			destPod := findPodByIP(event.Daddr)
			if destPod != nil && destPod.Metadata.Namespace == ns {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if len(peer.Ports) > 0 {
		matched := false
		for _, port := range peer.Ports {
			if event.Dport == port {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if len(peer.CIDRs) > 0 {
		matched := false
		for _, cidr := range peer.CIDRs {
			if ipInCIDR(event.Daddr, cidr) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	if len(peer.Labels) > 0 {
		destPod := findPodByIP(event.Daddr)
		if destPod == nil {
			return false
		}
		for k, v := range peer.Labels {
			if destPod.Metadata.Labels[k] != v {
				return false
			}
		}
	}

	return true
}

func ipInCIDR(ip net.IP, cidr string) bool {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	return ipNet.Contains(ip)
}

func findPodByName(name, namespace string) *KubeletPod {
	pods, err := fetchKubeletPods()
	if err != nil {
		return nil
	}

	for i := range pods.Items {
		if pods.Items[i].Metadata.Name == name && pods.Items[i].Metadata.Namespace == namespace {
			return &pods.Items[i]
		}
	}
	return nil
}

func findPodByIP(ip net.IP) *KubeletPod {
	pods, err := fetchKubeletPods()
	if err != nil {
		return nil
	}

	ipStr := ip.String()
	for i := range pods.Items {
		if pods.Items[i].Status.PodIP == ipStr {
			return &pods.Items[i]
		}
	}
	return nil
}

func resolveContainerInfo(cgroupID uint64, pid uint32) *ContainerInfo {
	cacheMutex.RLock()
	if info, ok := cgroupCache[cgroupID]; ok {
		cacheMutex.RUnlock()
		return info
	}
	cacheMutex.RUnlock()

	info := findContainerInfo(cgroupID, pid)

	cacheMutex.Lock()
	cgroupCache[cgroupID] = info
	cacheMutex.Unlock()

	return info
}

func findContainerInfo(cgroupID uint64, pid uint32) *ContainerInfo {
	info := &ContainerInfo{}

	cgroupFile := filepath.Join("/proc", fmt.Sprintf("%d", pid), "cgroup")
	data, err := os.ReadFile(cgroupFile)
	if err != nil {
		info.ContainerID = fmt.Sprintf("cgroup-%d", cgroupID)
		return info
	}

	content := string(data)
	info.CgroupPath = content

	matches := containerIDRegex.FindStringSubmatch(content)
	if len(matches) > 1 {
		info.ContainerID = matches[1][:12]
	} else {
		info.ContainerID = fmt.Sprintf("cgroup-%d", cgroupID)
	}

	podMatches := podUIDRegex.FindStringSubmatch(content)
	if len(podMatches) > 1 {
		podUID := podMatches[1]
		podInfo := getPodInfoByUID(podUID)
		if podInfo != nil {
			info.Pod = podInfo
		}
	}

	if info.Pod == nil {
		podInfo := getPodInfoByContainerID(info.ContainerID)
		if podInfo != nil {
			info.Pod = podInfo
		}
	}

	return info
}

func getPodInfoByUID(podUID string) *PodInfo {
	pods, err := fetchKubeletPods()
	if err != nil {
		return nil
	}

	for _, pod := range pods.Items {
		if pod.Metadata.UID == podUID {
			return &PodInfo{
				Name:      pod.Metadata.Name,
				Namespace: pod.Metadata.Namespace,
				PodUID:    pod.Metadata.UID,
			}
		}
	}
	return nil
}

func getPodInfoByContainerID(containerIDPrefix string) *PodInfo {
	pods, err := fetchKubeletPods()
	if err != nil {
		return nil
	}

	for _, pod := range pods.Items {
		for _, cs := range pod.Status.ContainerStatuses {
			if strings.Contains(cs.ContainerID, containerIDPrefix) {
				return &PodInfo{
					Name:      pod.Metadata.Name,
					Namespace: pod.Metadata.Namespace,
					PodUID:    pod.Metadata.UID,
				}
			}
		}
	}
	return nil
}

func fetchKubeletPods() (*KubeletPodList, error) {
	podCacheMutex.RLock()
	if podCache != nil && time.Since(podCacheTime) < podCacheTTL {
		podCacheMutex.RUnlock()
		return podCache, nil
	}
	podCacheMutex.RUnlock()

	urls := []string{
		"http://127.0.0.1:10255/pods",
		"https://127.0.0.1:10250/pods",
	}

	var lastErr error
	for _, url := range urls {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			lastErr = err
			continue
		}

		tokenPath := "/var/run/secrets/kubernetes.io/serviceaccount/token"
		if token, err := os.ReadFile(tokenPath); err == nil {
			req.Header.Set("Authorization", "Bearer "+string(token))
		}

		resp, err := kubeletClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("status code: %d", resp.StatusCode)
			continue
		}

		body, err := io.ReadAll(resp.Body)
		if err != nil {
			lastErr = err
			continue
		}

		var podList KubeletPodList
		if err := json.Unmarshal(body, &podList); err != nil {
			lastErr = err
			continue
		}

		podCacheMutex.Lock()
		podCache = &podList
		podCacheTime = time.Now()
		podCacheMutex.Unlock()

		return &podList, nil
	}

	return nil, fmt.Errorf("failed to fetch pods from kubelet: %v", lastErr)
}

func intToIP(ip uint32) net.IP {
	ipBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(ipBytes, ip)
	return net.IP(ipBytes)
}

func parseEvent(data []byte) (*TcpEvent, error) {
	if len(data) < C.sizeof_struct_event {
		return nil, fmt.Errorf("data too small: %d < %d", len(data), C.sizeof_struct_event)
	}

	event := &TcpEvent{
		Pid:      binary.LittleEndian.Uint32(data[0:4]),
		Tgid:     binary.LittleEndian.Uint32(data[4:8]),
		CgroupId: binary.LittleEndian.Uint64(data[8:16]),
		Comm:     strings.TrimRight(string(data[16:32]), "\x00"),
		Saddr:    intToIP(binary.LittleEndian.Uint32(data[32:36])),
		Daddr:    intToIP(binary.LittleEndian.Uint32(data[36:40])),
		Sport:    binary.LittleEndian.Uint16(data[40:42]),
		Dport:    binary.LittleEndian.Uint16(data[42:44]),
		IsAccept: data[44] != 0,
	}

	containerInfo := resolveContainerInfo(event.CgroupId, event.Tgid)
	event.ContainerID = containerInfo.ContainerID
	if containerInfo.Pod != nil {
		event.PodName = containerInfo.Pod.Name
		event.Namespace = containerInfo.Pod.Namespace
	}

	return event, nil
}

func printEvent(event *TcpEvent, violation *PolicyViolation) {
	action := "CONNECT"
	if event.IsAccept {
		action = "ACCEPT "
	}

	if violation != nil {
		severityColor := color.New(color.FgRed, color.Bold).SprintFunc()
		warnColor := color.New(color.FgHiYellow, color.Bold).SprintFunc()
		highlight := color.New(color.BgRed, color.FgWhite, color.Bold).SprintFunc()

		fmt.Printf("\n%s\n", warnColor("═══════════════════════════════════════════════════════════════════════════════"))
		fmt.Printf("%s\n", severityColor("⚠️  POLICY VIOLATION DETECTED ⚠️"))
		fmt.Printf("Policy: %s\n", violation.Policy.Name)
		fmt.Printf("Description: %s\n", violation.Policy.Description)
		fmt.Printf("Severity: %s\n", severityColor(strings.ToUpper(violation.Policy.Severity)))
		fmt.Printf("%s\n", warnColor("───────────────────────────────────────────────────────────────────────────────"))

		if event.PodName != "" {
			fmt.Printf(highlight("[%s]")+" PID: %-6d TID: %-6d NS: %-10s Pod: %-20s Container: %-12s Comm: %-16s %s:%d -> %s:%d\n",
				action,
				event.Tgid,
				event.Pid,
				event.Namespace,
				event.PodName,
				event.ContainerID,
				event.Comm,
				event.Saddr,
				event.Sport,
				event.Daddr,
				event.Dport,
			)
		} else {
			fmt.Printf(highlight("[%s]")+" PID: %-6d TID: %-6d Container: %-12s Comm: %-16s %s:%d -> %s:%d\n",
				action,
				event.Tgid,
				event.Pid,
				event.ContainerID,
				event.Comm,
				event.Saddr,
				event.Sport,
				event.Daddr,
				event.Dport,
			)
		}
		fmt.Printf("%s\n\n", warnColor("═══════════════════════════════════════════════════════════════════════════════"))
	} else {
		if event.PodName != "" {
			fmt.Printf("[%s] PID: %-6d TID: %-6d NS: %-10s Pod: %-20s Container: %-12s Comm: %-16s %s:%d -> %s:%d\n",
				action,
				event.Tgid,
				event.Pid,
				event.Namespace,
				event.PodName,
				event.ContainerID,
				event.Comm,
				event.Saddr,
				event.Sport,
				event.Daddr,
				event.Dport,
			)
		} else {
			fmt.Printf("[%s] PID: %-6d TID: %-6d Container: %-12s Comm: %-16s %s:%d -> %s:%d\n",
				action,
				event.Tgid,
				event.Pid,
				event.ContainerID,
				event.Comm,
				event.Saddr,
				event.Sport,
				event.Daddr,
				event.Dport,
			)
		}
	}
}

func main() {
	flag.StringVar(&policyFile, "policy", "", "Path to network policy YAML file")
	flag.Parse()

	if err := loadPolicy(policyFile); err != nil {
		log.Fatalf("Failed to load policy: %v", err)
	}

	bpfFile := "tcp_monitor.bpf.o"
	if _, err := os.Stat(bpfFile); os.IsNotExist(err) {
		log.Fatalf("eBPF object file not found: %s. Run 'make' first.", bpfFile)
	}

	module, err := libbpfgo.NewModuleFromFile(bpfFile)
	if err != nil {
		log.Fatalf("failed to open eBPF module: %v", err)
	}
	defer module.Close()

	err = module.BPFLoadObject()
	if err != nil {
		log.Fatalf("failed to load eBPF object: %v", err)
	}

	probes := []struct {
		name     string
		symbol   string
		isKret   bool
	}{
		{"tcp_connect", "tcp_connect", false},
		{"tcp_connect_ret", "tcp_connect", true},
		{"tcp_accept", "tcp_accept", false},
		{"tcp_accept_ret", "tcp_accept", true},
	}

	for _, p := range probes {
		prog, err := module.GetProgram(p.name)
		if err != nil {
			log.Fatalf("failed to get program %s: %v", p.name, err)
		}

		var link *libbpfgo.BPFLink
		if p.isKret {
			link, err = prog.AttachKretprobe(p.symbol)
		} else {
			link, err = prog.AttachKprobe(p.symbol)
		}
		if err != nil {
			log.Fatalf("failed to attach %s: %v", p.name, err)
		}
		defer link.Destroy()
	}

	rb, err := module.InitRingBuf("events", func(data []byte) {
		event, err := parseEvent(data)
		if err != nil {
			log.Printf("failed to parse event: %v", err)
			return
		}

		violation := checkPolicy(event)
		printEvent(event, violation)
	})
	if err != nil {
		log.Fatalf("failed to initialize ring buffer: %v", err)
	}
	defer rb.Close()

	err = rb.Start()
	if err != nil {
		log.Fatalf("failed to start ring buffer: %v", err)
	}

	fmt.Println("TCP connection monitor started. Press Ctrl+C to exit.")
	if networkPolicy != nil {
		fmt.Printf("Policy enforcement enabled: %d policies loaded from %s\n", len(networkPolicy.Policies), policyFile)
	}
	fmt.Println("=====================================================================================================================")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig

	fmt.Println("\nStopping...")
}

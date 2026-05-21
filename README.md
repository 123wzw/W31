# TCP eBPF Monitor

基于 eBPF 的 TCP 连接监控工具，实时监控容器内进程的网络连接信息。

## 功能特性

- 实时监控 `tcp_connect` 和 `tcp_accept` 内核函数
- 显示进程 PID、TID、进程名
- 识别容器 ID（支持 Docker、containerd 等运行时）
- **Kubernetes 支持**：自动识别 Pod 名称和 Namespace
- **网络策略违规检测**：支持 YAML 定义网络策略，实时检测并高亮报警
- 显示源/目标 IP 地址和端口
- 区分主动连接（CONNECT）和被动接受（ACCEPT）
- 高效的 eBPF Ring Buffer 数据传输
- 智能缓存机制，避免频繁请求 kubelet API

## 系统要求

### 内核要求
- Linux 内核 >= 5.8（支持 BTF）
- 内核开启 CONFIG_DEBUG_INFO_BTF=y
- 内核开启 CONFIG_BPF=y
- 内核开启 CONFIG_BPF_SYSCALL=y
- 内核开启 CONFIG_KPROBE=y

### 编译依赖
- clang >= 11
- llvm >= 11
- bpftool
- libbpf-dev
- golang >= 1.21
- make

### 安装依赖 (Ubuntu/Debian)
```bash
sudo apt-get update
sudo apt-get install -y clang llvm libbpf-dev linux-tools-$(uname -r) linux-tools-generic golang make
```

### 安装依赖 (CentOS/RHEL)
```bash
sudo yum install -y clang llvm libbpf-devel bpftool golang make
```

## 编译

```bash
# 生成 vmlinux.h（首次编译或内核更新后需要）
make vmlinux

# 编译 eBPF 程序和 Go 主程序
make
```

编译完成后会生成：
- `tcp_monitor.bpf.o` - eBPF 目标文件
- `tcp_monitor` - Go 主程序二进制文件

## 使用

### 运行
```bash
# 需要 root 权限
sudo ./tcp_monitor
```

### 输出示例
```
TCP connection monitor started. Press Ctrl+C to exit.
=====================================================================
[CONNECT] PID: 12345  TID: 12345  Container: a1b2c3d4e5f6  Comm: curl            10.0.0.5:54321 -> 8.8.8.8:443
[ACCEPT ] PID: 54321  TID: 54321  Container: f6e5d4c3b2a1  Comm: nginx           0.0.0.0:80    -> 10.0.0.10:12345
[CONNECT] PID: 9876   TID: 9876   Container: host         Comm: wget            192.168.1.100:33456 -> 192.168.1.1:8080
```

### 输出字段说明

| 字段 | 说明 |
|------|------|
| CONNECT/ACCEPT | 连接类型：主动连接/被动接受 |
| PID | 进程 ID |
| TID | 线程 ID |
| Container | 容器 ID（前 12 位），非容器进程显示 `host` 或 cgroup ID |
| Comm | 进程名（comm） |
| 源IP:源端口 | 本地地址和端口 |
| 目标IP:目标端口 | 远程地址和端口 |

## 工作原理

### eBPF 程序
1. **kprobe/tcp_connect**: 捕获进程发起的 TCP 连接
2. **kretprobe/tcp_connect**: 在连接成功后发送事件
3. **kprobe/tcp_accept**: 捕获进程接受的 TCP 连接
4. **kretprobe/tcp_accept**: 在接受成功后发送事件

### 数据流程
1. eBPF 程序挂载在内核函数上
2. 当事件触发时，收集 PID、cgroup ID、IP、端口等信息
3. 通过 Ring Buffer 将事件发送到用户空间
4. Go 程序接收事件，解析 cgroup ID 为容器 ID
5. 格式化输出到终端

## 常见问题

### 1. 编译时找不到 vmlinux.h
运行 `make vmlinux` 生成，确保已安装 bpftool。

### 2. 运行时权限不足
需要 root 权限加载 eBPF 程序，使用 `sudo` 运行。

### 3. 容器 ID 显示为 cgroup-xxx
可能的原因：
- 进程不在容器中运行
- cgroup v1/v2 路径格式不匹配
- 容器运行时未使用标准 cgroup 路径

### 4. 看不到任何输出
- 确保系统中有 TCP 连接发生
- 检查内核是否支持 eBPF 和 BTF
- 查看 dmesg 是否有相关错误信息

## 项目结构

```
.
├── main.go              # Go 主程序
├── tcp_monitor.bpf.c    # eBPF C 程序
├── Makefile             # 编译脚本
├── go.mod               # Go 模块依赖
└── README.md            # 说明文档
```

## 技术实现细节

### 容器 ID 识别
通过解析 `/proc/[pid]/cgroup` 文件中的 64 位十六进制字符串来识别容器 ID。支持：
- Docker
- containerd
- Kubernetes (Podman)

### Kubernetes Pod 信息解析
1. **Pod UID 提取**：从 cgroup 路径中匹配 `pod<UUID>` 格式提取 Pod UID
2. **Kubelet API 查询**：通过 kubelet 的 `/pods` 端点获取节点上所有 Pod 信息
   - 优先尝试只读端口 `http://127.0.0.1:10255/pods`
   - 回退到安全端口 `https://127.0.0.1:10250/pods`（使用 ServiceAccount token 认证）
3. **容器 ID 匹配**：通过容器 ID 前缀匹配 Pod 的 containerStatuses

### 网络策略检测
1. **策略加载**：程序启动时加载 YAML 策略文件
2. **实时匹配**：每个连接事件都会与所有策略进行匹配
3. **匹配逻辑**：
   - 源端和目的端需同时满足策略定义的规则
   - 多个规则字段之间为 AND 关系
   - 同一字段内多个值为 OR 关系
4. **违规报警**：匹配到 deny 策略时，高亮显示违规信息

### 性能优化
- 使用 BPF Ring Buffer 替代 Perf Buffer，减少内存拷贝
- cgroup ID 到容器信息的映射缓存，避免重复查找
- kubelet Pod 列表缓存（默认 30 秒 TTL），避免频繁 API 调用
- 仅在连接成功时发送事件，过滤失败的连接尝试

## License

GPL v2 (与 eBPF 程序许可证一致)

## Kubernetes 部署

可以通过 DaemonSet 在 Kubernetes 集群中部署此工具：

```yaml
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: tcp-ebpf-monitor
  namespace: kube-system
  labels:
    k8s-app: tcp-ebpf-monitor
spec:
  selector:
    matchLabels:
      name: tcp-ebpf-monitor
  template:
    metadata:
      labels:
        name: tcp-ebpf-monitor
    spec:
      hostPID: true
      hostNetwork: true
      containers:
      - name: tcp-monitor
        image: your-repo/tcp-ebpf-monitor:latest
        securityContext:
          privileged: true
        volumeMounts:
        - name: kernel-debug
          mountPath: /sys/kernel/debug
        - name: proc
          mountPath: /proc
          readOnly: true
      volumes:
      - name: kernel-debug
        hostPath:
          path: /sys/kernel/debug
      - name: proc
        hostPath:
          path: /proc
```

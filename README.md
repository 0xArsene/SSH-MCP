# Linux SSH MCP 服务端

粗糙但能工作的SSH MCP，用于练习MCP开发

> 只支持Linux

## 实现

- PTY Trick解决交互式shell问题
- 自动接收HostKey
- 通过标记解决粘包问题

## MCP 工具

* **`ssh_connect`**：建立持久性 SSH 连接（支持主机、端口、密码、私钥绝对路径以及描述性标签）。
* **`ssh_send_command`**：向指定会话发送命令。
* **`ssh_write_input`**：发送交互式原始输入（如密码、确认选择等）。专为交互中途的输入而设计，不会添加echo标记。
* **`ssh_read_output`**：读取当前 PTY 的缓冲区残存输出。
* **`ssh_list_sessions`**：查看当前活动中的 SSH 会话列表。
* **`ssh_close_session`**：杀死进程关闭 PTY 文件描述符。

---

### 在 Claude Desktop 等 Agent 配置文件中的集成

Claude Code配置：

```json
{
  "mcpServers": {
    "linux-ssh-mcp": {
      "command": "uv",
      "args": [
        "run",
        "--directory",
        "/absolute/path/to/Linux SSH MCP",
        "python",
        "server.py"
      ]
    }
  }
}
```

## demo

![demo](demo.png)

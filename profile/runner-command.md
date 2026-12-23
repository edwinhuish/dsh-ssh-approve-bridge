# profile runnerCommand —— 沙箱遮蔽 bind 的插入脚本

`~/.dsh/profiles/desktop/cordis.patch.yml` 里 `id: sandbox` 的
`config.runnerCommand` 当前生效的**原文**。DSH 把 profile 参数追加在它后面，
本脚本重建 bwrap 命令行：在 `--die-with-parent` 之后插入遮蔽 bind，
然后原样接上其余参数与命令。

修改后必须同步验证三件事：沙箱内 `ls /run/user/1000/gnupg` 只见代理 socket、
`wc -c ~/.ssh/id_rsa` 为 0、连接 `~/.dsh/ssh-authorize/reg/agent-registry.sock`
得到 FileNotFoundError。

```yaml
    runnerCommand:
      - /bin/bash
      - -c
      - |
        export PATH="/home/edwin/.dsh/ssh-authorize/bin:$PATH"
        sentinel=0
        out=(/usr/bin/bwrap)
        while [ $# -gt 0 ]; do
          a="$1"
          out+=("$a")
          shift
          if [ "$a" = "--die-with-parent" ]; then
            sentinel=1
            out+=(--ro-bind /home/edwin/.dsh/ssh-authorize/gnupg-sock /run/user/1000/gnupg
                  --tmpfs /home/edwin/.dsh/ssh-authorize/reg
                  --ro-bind /home/edwin/.dsh/ssh-authorize/mask/empty /home/edwin/.ssh/id_rsa
                  --ro-bind /home/edwin/.dsh/ssh-authorize/mask/empty /home/edwin/.ssh/id_rsa.ppk)
          elif [ "$a" = "--" ]; then
            break
          fi
        done
        [ "$sentinel" = 1 ] || { echo "dsh-runner: 未找到 --die-with-parent，遮蔽 bind 无法插入，拒绝启动" >&2; exit 97; }
        exec "${out[@]}" "$@"
        
      - dsh-runner
```

各 bind 的作用与安全依据见 README 的「安装 → 沙箱遮蔽」与「安全模型」。

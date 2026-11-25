// Command slider-ctl drives a running Slider Desktop instance from the terminal,
// scripts, or AI coding agents.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
)

type ctlMeta struct {
	Socket string `json:"socket"`
	URL    string `json:"url"`
	Token  string `json:"token"`
	PID    int    `json:"pid"`
}

type ctlClient struct {
	httpClient *http.Client
	baseURL    string
	token      string
}

func newCtlClient() (*ctlClient, error) {
	if sock := os.Getenv("SLIDER_CTL_SOCK"); sock != "" {
		return unixClient(sock), nil
	}
	if u := os.Getenv("SLIDER_CTL_URL"); u != "" {
		return tcpClient(u, os.Getenv("SLIDER_CTL_TOKEN")), nil
	}

	base, err := os.UserConfigDir()
	if err != nil {
		base = os.TempDir()
	}
	metaPath := filepath.Join(base, "slider-desktop", "ctl.json")
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		return nil, fmt.Errorf("cannot locate running Slider Desktop (%s): %w", metaPath, err)
	}
	var m ctlMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", metaPath, err)
	}
	if m.Socket != "" {
		return unixClient(m.Socket), nil
	}
	if m.URL != "" {
		return tcpClient(m.URL, m.Token), nil
	}
	return nil, errors.New("ctl.json has neither socket nor url")
}

func unixClient(sock string) *ctlClient {
	return &ctlClient{
		baseURL: "http://slider-ctl",
		httpClient: &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", sock)
				},
			},
		},
	}
}

func tcpClient(baseURL, token string) *ctlClient {
	return &ctlClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		token:      token,
		httpClient: &http.Client{},
	}
}

func (c *ctlClient) do(method, path string, body any) ([]byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.baseURL+path, r)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(out, &e) == nil && e.Error != "" {
			return nil, errors.New(e.Error)
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func (c *ctlClient) ui(action string, params map[string]any) (json.RawMessage, error) {
	raw, err := c.do(http.MethodPost, "/ctl/v1/ui", map[string]any{
		"action": action,
		"params": params,
	})
	if err != nil {
		return nil, err
	}
	var res struct {
		OK    bool            `json:"ok"`
		Data  json.RawMessage `json:"data"`
		Error string          `json:"error"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	if !res.OK {
		if res.Error != "" {
			return nil, errors.New(res.Error)
		}
		return nil, errors.New("action failed")
	}
	return res.Data, nil
}

func printJSON(raw []byte) {
	fmt.Println(string(bytes.TrimSpace(raw)))
}

func main() {
	var outputFmt string

	root := &cobra.Command{
		Use:           "slider-ctl",
		Short:         "Control a running Slider Desktop instance",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			switch strings.ToLower(strings.TrimSpace(outputFmt)) {
			case "json", "text":
				outputFmt = strings.ToLower(strings.TrimSpace(outputFmt))
				return nil
			default:
				return fmt.Errorf("invalid --output %q (expected json or text)", outputFmt)
			}
		},
	}
	root.PersistentFlags().StringVarP(&outputFmt, "output", "o", "json", "Output format: json or text")

	// status
	root.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Show running Slider Desktop status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newCtlClient()
			if err != nil {
				return err
			}
			raw, err := c.do(http.MethodGet, "/ctl/v1/status", nil)
			if err != nil {
				return err
			}
			if outputFmt == "json" {
				printJSON(raw)
				return nil
			}
			var st struct {
				PID       int `json:"pid"`
				Hubs      int `json:"hubs"`
				Sessions  int `json:"sessions"`
				Shells    int `json:"shells"`
				Transfers int `json:"transfers"`
			}
			if err := json.Unmarshal(raw, &st); err != nil {
				return err
			}
			fmt.Printf("pid=%d hubs=%d sessions=%d shells=%d transfers=%d\n", st.PID, st.Hubs, st.Sessions, st.Shells, st.Transfers)
			return nil
		},
	})

	// hosts
	{
		var tag, hub string
		hostsCmd := &cobra.Command{
			Use:   "hosts",
			Short: "List connected remote hosts",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				c, err := newCtlClient()
				if err != nil {
					return err
				}
				q := url.Values{}
				if tag != "" {
					q.Set("tag", tag)
				}
				if hub != "" {
					q.Set("hub", hub)
				}
				path := "/ctl/v1/hosts"
				if enc := q.Encode(); enc != "" {
					path += "?" + enc
				}
				raw, err := c.do(http.MethodGet, path, nil)
				if err != nil {
					return err
				}
				if outputFmt == "json" {
					printJSON(raw)
					return nil
				}
				var hosts []struct {
					Hub      string   `json:"hub"`
					ID       int64    `json:"id"`
					Hostname string   `json:"hostname"`
					User     string   `json:"user"`
					System   string   `json:"system"`
					Distro   string   `json:"distro"`
					Shell    string   `json:"shell"`
					AdvShell string   `json:"adv_shell"`
					Tags     []string `json:"tags"`
				}
				if err := json.Unmarshal(raw, &hosts); err != nil {
					return err
				}
				tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
				_, _ = fmt.Fprintln(tw, "HUB\tID\tHOST\tOS\tSHELL\tTAGS")
				for _, h := range hosts {
					osName := h.Distro
					if osName == "" {
						osName = h.System
					}
					sh := h.AdvShell
					if sh == "" {
						sh = h.Shell
					}
					_, _ = fmt.Fprintf(tw, "%s\t#%d\t%s@%s\t%s\t%s\t%s\n", h.Hub, h.ID, h.User, h.Hostname, osName, sh, strings.Join(h.Tags, ","))
				}
				return tw.Flush()
			},
		}
		hostsCmd.Flags().StringVarP(&tag, "tag", "t", "", "Filter by tag")
		hostsCmd.Flags().StringVar(&hub, "hub", "", "Filter by hub handle")
		root.AddCommand(hostsCmd)
	}

	// panes
	root.AddCommand(&cobra.Command{
		Use:   "panes",
		Short: "List open terminal panes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newCtlClient()
			if err != nil {
				return err
			}
			data, err := c.ui("list_panes", nil)
			if err != nil {
				return err
			}
			if outputFmt == "json" {
				printJSON(data)
				return nil
			}
			var panes []struct {
				Key       string `json:"key"`
				Workspace string `json:"workspace"`
				Host      string `json:"host"`
				Hub       string `json:"hub"`
				ID        int64  `json:"id"`
				Local     bool   `json:"local"`
				Active    bool   `json:"active"`
				Cwd       string `json:"cwd"`
				Agent     string `json:"agent_state"`
			}
			if err := json.Unmarshal(data, &panes); err != nil {
				return err
			}
			tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "KEY\tACT\tWORKSPACE\tTARGET\tCWD\tSTATUS")
			for _, p := range panes {
				act := ""
				if p.Active {
					act = "*"
				}
				target := p.Host
				if p.Local {
					target += " (local)"
				} else {
					target += fmt.Sprintf(" (%s #%d)", p.Hub, p.ID)
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", p.Key, act, p.Workspace, target, p.Cwd, p.Agent)
			}
			return tw.Flush()
		},
	})

	// new
	{
		var host, cwd, runCmd, title string
		newCmd := &cobra.Command{
			Use:   "new",
			Short: "Open a new workspace tab (local or remote host)",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				c, err := newCtlClient()
				if err != nil {
					return err
				}
				data, err := c.ui("new_tab", map[string]any{
					"host":  host,
					"cwd":   cwd,
					"cmd":   runCmd,
					"title": title,
				})
				if err != nil {
					return err
				}
				if outputFmt == "json" {
					printJSON(data)
					return nil
				}
				var res struct {
					PaneKey string `json:"pane_key"`
					Host    string `json:"host"`
				}
				if err := json.Unmarshal(data, &res); err != nil {
					return err
				}
				fmt.Printf("%s\t%s\n", res.PaneKey, res.Host)
				return nil
			},
		}
		newCmd.Flags().StringVarP(&host, "host", "H", "", "Target host (hostname, #id, @tag, or local)")
		newCmd.Flags().StringVarP(&cwd, "cwd", "c", "", "Initial working directory")
		newCmd.Flags().StringVar(&runCmd, "cmd", "", "Command to run after opening")
		newCmd.Flags().StringVar(&title, "title", "", "Workspace tab title")
		root.AddCommand(newCmd)
	}

	// split
	{
		var pane, host, cwd, runCmd string
		splitCmd := &cobra.Command{
			Use:       "split [right|down|left|top]",
			Short:     "Split a pane with a local or remote shell",
			Args:      cobra.MaximumNArgs(1),
			ValidArgs: []string{"right", "down", "bottom", "left", "top"},
			RunE: func(cmd *cobra.Command, args []string) error {
				side := "right"
				if len(args) == 1 {
					switch args[0] {
					case "right", "left", "top", "bottom":
						side = args[0]
					case "down":
						side = "bottom"
					default:
						return fmt.Errorf("invalid split direction %q (expected right, down, left, or top)", args[0])
					}
				}
				c, err := newCtlClient()
				if err != nil {
					return err
				}
				data, err := c.ui("split", map[string]any{
					"side": side,
					"pane": pane,
					"host": host,
					"cwd":  cwd,
					"cmd":  runCmd,
				})
				if err != nil {
					return err
				}
				if outputFmt == "json" {
					printJSON(data)
					return nil
				}
				var res struct {
					PaneKey string `json:"pane_key"`
					Host    string `json:"host"`
				}
				if err := json.Unmarshal(data, &res); err != nil {
					return err
				}
				fmt.Printf("%s\t%s\n", res.PaneKey, res.Host)
				return nil
			},
		}
		splitCmd.Flags().StringVarP(&pane, "pane", "p", "", "Pane key to split (default: active)")
		splitCmd.Flags().StringVarP(&host, "host", "H", "", "Target host (hostname, #id, @tag, or local)")
		splitCmd.Flags().StringVarP(&cwd, "cwd", "c", "", "Initial working directory")
		splitCmd.Flags().StringVar(&runCmd, "cmd", "", "Command to run after opening")
		root.AddCommand(splitCmd)
	}

	// send
	{
		var pane string
		var enter bool
		sendCmd := &cobra.Command{
			Use:   "send <text...>",
			Short: "Send text to a pane",
			Args:  cobra.MinimumNArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				c, err := newCtlClient()
				if err != nil {
					return err
				}
				text := strings.Join(args, " ")
				if enter {
					text += "\n"
				}
				data, err := c.ui("send_text", map[string]any{
					"pane": pane,
					"text": text,
				})
				if err != nil {
					return err
				}
				if outputFmt == "json" {
					printJSON(data)
					return nil
				}
				var res struct {
					PaneKey string `json:"pane_key"`
				}
				if err := json.Unmarshal(data, &res); err != nil {
					return err
				}
				fmt.Printf("sent to %s\n", res.PaneKey)
				return nil
			},
		}
		sendCmd.Flags().StringVarP(&pane, "pane", "p", "", "Pane key (default: active)")
		sendCmd.Flags().BoolVar(&enter, "enter", true, "Append newline after text")
		root.AddCommand(sendCmd)
	}

	// focus
	root.AddCommand(&cobra.Command{
		Use:   "focus <pane>",
		Short: "Focus a pane by key",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := newCtlClient()
			if err != nil {
				return err
			}
			data, err := c.ui("focus", map[string]any{"pane": args[0]})
			if err != nil {
				return err
			}
			if outputFmt == "json" {
				printJSON(data)
				return nil
			}
			fmt.Printf("focused %s\n", args[0])
			return nil
		},
	})

	// close
	{
		var pane string
		closeCmd := &cobra.Command{
			Use:   "close",
			Short: "Close a pane",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				c, err := newCtlClient()
				if err != nil {
					return err
				}
				data, err := c.ui("close", map[string]any{"pane": pane})
				if err != nil {
					return err
				}
				if outputFmt == "json" {
					printJSON(data)
					return nil
				}
				var res struct {
					Closed string `json:"closed"`
				}
				if err := json.Unmarshal(data, &res); err != nil {
					return err
				}
				fmt.Printf("closed %s\n", res.Closed)
				return nil
			},
		}
		closeCmd.Flags().StringVarP(&pane, "pane", "p", "", "Pane key (default: active)")
		root.AddCommand(closeCmd)
	}

	// sftp
	{
		var host, path string
		sftpCmd := &cobra.Command{
			Use:   "sftp",
			Short: "Open SFTP browser on a remote host",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				c, err := newCtlClient()
				if err != nil {
					return err
				}
				data, err := c.ui("open_sftp", map[string]any{"host": host, "path": path})
				if err != nil {
					return err
				}
				if outputFmt == "json" {
					printJSON(data)
					return nil
				}
				var res struct {
					Hub string `json:"hub"`
					ID  int64  `json:"id"`
				}
				if err := json.Unmarshal(data, &res); err != nil {
					return err
				}
				fmt.Printf("opened sftp %s #%d\n", res.Hub, res.ID)
				return nil
			},
		}
		sftpCmd.Flags().StringVarP(&host, "host", "H", "", "Target host (hostname, #id, or @tag)")
		sftpCmd.Flags().StringVar(&path, "path", "", "Initial remote path")
		_ = sftpCmd.MarkFlagRequired("host")
		root.AddCommand(sftpCmd)
	}

	// pick
	{
		var title, placeholder string
		pickCmd := &cobra.Command{
			Use:   "pick [items...]",
			Short: "Prompt user to pick an item in Desktop UI",
			RunE: func(cmd *cobra.Command, args []string) error {
				items := args
				if len(items) == 0 {
					sc := bufio.NewScanner(os.Stdin)
					for sc.Scan() {
						if line := strings.TrimSpace(sc.Text()); line != "" {
							items = append(items, line)
						}
					}
				}
				if len(items) == 0 {
					return errors.New("no items provided (pass args or pipe lines on stdin)")
				}
				c, err := newCtlClient()
				if err != nil {
					return err
				}
				data, err := c.ui("pick", map[string]any{
					"title":       title,
					"placeholder": placeholder,
					"items":       items,
				})
				if err != nil {
					return err
				}
				var out struct {
					Cancelled bool   `json:"cancelled"`
					Value     string `json:"value"`
				}
				if err := json.Unmarshal(data, &out); err != nil {
					return err
				}
				if out.Cancelled {
					os.Exit(1)
				}
				if outputFmt == "json" {
					b, _ := json.Marshal(map[string]string{"value": out.Value})
					printJSON(b)
					return nil
				}
				fmt.Println(out.Value)
				return nil
			},
		}
		pickCmd.Flags().StringVar(&title, "title", "Pick", "Prompt title")
		pickCmd.Flags().StringVar(&placeholder, "placeholder", "", "Filter placeholder")
		root.AddCommand(pickCmd)
	}

	// input
	{
		var title, placeholder, value string
		inputCmd := &cobra.Command{
			Use:   "input",
			Short: "Prompt user for text input in Desktop UI",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, args []string) error {
				c, err := newCtlClient()
				if err != nil {
					return err
				}
				data, err := c.ui("input", map[string]any{
					"title":       title,
					"placeholder": placeholder,
					"value":       value,
				})
				if err != nil {
					return err
				}
				var out struct {
					Cancelled bool   `json:"cancelled"`
					Value     string `json:"value"`
				}
				if err := json.Unmarshal(data, &out); err != nil {
					return err
				}
				if out.Cancelled {
					os.Exit(1)
				}
				if outputFmt == "json" {
					b, _ := json.Marshal(map[string]string{"value": out.Value})
					printJSON(b)
					return nil
				}
				fmt.Println(out.Value)
				return nil
			},
		}
		inputCmd.Flags().StringVar(&title, "title", "Input", "Prompt title")
		inputCmd.Flags().StringVar(&placeholder, "placeholder", "", "Input placeholder")
		inputCmd.Flags().StringVar(&value, "value", "", "Initial value")
		root.AddCommand(inputCmd)
	}

	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "slider-ctl: %v\n", err)
		os.Exit(1)
	}
}

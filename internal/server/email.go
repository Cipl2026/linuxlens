package server

import (
	"encoding/json"
	"fmt"
	"net/smtp"
	"os"
	"strings"
	"sync"
)

type emailConfig struct { Host string `json:"host"`; Port string `json:"port"`; User string `json:"user"`; Password string `json:"password"`; From string `json:"from"`; To string `json:"to"` }
type emailNotifier struct { mu sync.Mutex; cfg emailConfig; path string }

func newEmailNotifier() *emailNotifier { n := &emailNotifier{path: "/var/lib/linuxlens/email.json", cfg: emailConfig{Host:"smtp.gmail.com", Port:"587"}}; if b, err := os.ReadFile(n.path); err == nil { _ = json.Unmarshal(b, &n.cfg) }; return n }
func (n *emailNotifier) save(c emailConfig) error { b, err := json.Marshal(c); if err != nil { return err }; if err = os.WriteFile(n.path, b, 0o600); err != nil { return err }; n.cfg = c; return nil }
func (n *emailNotifier) send(subject, body string) error { n.mu.Lock(); defer n.mu.Unlock(); c := n.cfg; recipients := strings.Split(c.To, ","); if c.Host==""||c.Port==""||c.User==""||c.Password==""||c.From==""||len(recipients)==0 { return fmt.Errorf("email settings are incomplete") }; msg := []byte("From: "+c.From+"\r\nTo: "+strings.Join(recipients, ", ")+"\r\nSubject: "+subject+"\r\n\r\n"+body+"\r\n"); return smtp.SendMail(c.Host+":"+c.Port, smtp.PlainAuth("", c.User, c.Password, c.Host), c.From, recipients, msg) }
func (n *emailNotifier) public() emailConfig { n.mu.Lock(); defer n.mu.Unlock(); c:=n.cfg; c.Password=""; return c }
func cleanEmail(v string) string { return strings.TrimSpace(v) }

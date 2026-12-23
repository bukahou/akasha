package verification

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"strconv"
	"sync"
	"time"
)

// 没有码可计次时 (「根本没有」、已过期), 同样的几次写记在占位的行与键上: 核对一个码要几次存储往返, 不随这个主体有没有待用的码而变。
// 注册、找回、凭设定码设口令对外不说账号在不在, 而码只发给有账号的那一边 (注册反过来) —— 往返少一次, 耗时就说出来了。

const (
	// decoySlots 占位的行与键各有几份, 按主体的哈希分。不按主体各开一份: 主体是随便填的地址, 各开一份会把计数存储灌满,
	// 有条目上限的后端会因此挤掉别人的计数。分成几份而不是一份: 同时来的请求不都排在同一个行锁上。
	decoySlots = 16
	// decoyTTL 占位的行多久过期 (由清理任务删掉, 用到时再写)
	decoyTTL = 24 * time.Hour
)

// decoySlot 这个主体用第几份。
func decoySlot(subject string) string {
	sum := sha256.Sum256([]byte(subject))
	return strconv.Itoa(int(sum[0]) % decoySlots)
}

// decoyFailureKey 占位的累计失败键 (NUL 开头, 与真的主体不撞)。
func decoyFailureKey(purpose, subject string) string {
	return FailureKey(purpose, "\x00none:"+decoySlot(subject))
}

// decoyRows 占位的码行。每个进程各有自己的一组 (主体里带进程的随机编号): 一个 (用途, 主体) 只有一行, 几个副本共用的话,
// 各自重写会互相作废。
type decoyRows struct {
	mu       sync.Mutex
	instance string
	ids      map[string]string
}

func newDecoyRows() (*decoyRows, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("生成占位行的编号失败: %w", err)
	}
	return &decoyRows{instance: fmt.Sprintf("%x", b), ids: map[string]string{}}, nil
}

func (d *decoyRows) id(key string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ids[key]
}

func (d *decoyRows) remember(key, id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ids[key] = id
}

// bumpDecoy 给占位的那一行计一次: 与给真的那一行计次是同一个存储、同一条语句。那一行还没写过 (或已被清理) 时现写一行,
// 只有这一次多一次写。
func (c *Codes) bumpDecoy(ctx context.Context, purpose, subject string) error {
	slot := decoySlot(subject)
	key := purpose + "\x00" + slot
	if id := c.decoys.id(key); id != "" {
		n, err := c.o.Store.BumpCodeAttempts(ctx, id)
		if err != nil || n > 0 {
			return err
		}
	}
	unguessable := make([]byte, sha256.Size)
	if _, err := rand.Read(unguessable); err != nil {
		return fmt.Errorf("生成占位行失败: %w", err)
	}
	rec := Record{Purpose: purpose, Subject: "\x00none:" + c.decoys.instance + ":" + slot, ExpiresAt: c.o.Now().Add(decoyTTL)}
	id, err := c.o.Store.IssueCode(ctx, rec, unguessable)
	if err != nil {
		return err
	}
	c.decoys.remember(key, id)
	return nil
}

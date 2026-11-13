package observation

import "github.com/AdmrlOS/admiral-edgewire-platform/internal/engine/session"

type ownedSession struct {
	session.Session
	life     *Lifecycle
	finished chan struct{}
}

func Own(s session.Session, l *Lifecycle) session.Session {
	o := &ownedSession{Session: s, life: l, finished: make(chan struct{})}
	go func() { <-s.Done(); l.Finish(); close(o.finished) }()
	return o
}
func (o *ownedSession) Lifecycle() *Lifecycle { return o.life }
func (o *ownedSession) Close(code session.ErrorCode, reason string) error {
	err := o.Session.Close(code, reason)
	<-o.finished
	return err
}
func (o *ownedSession) Revoke(reason string) error {
	err := o.Session.Revoke(reason)
	<-o.finished
	return err
}
func Get(s session.Session) *Lifecycle { return s.(interface{ Lifecycle() *Lifecycle }).Lifecycle() }

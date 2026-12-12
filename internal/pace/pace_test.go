package pace

import (
	"sync"
	"testing"
	"time"
)

// take receives the value waiting on s.Changed without blocking, and reports
// whether one was waiting.
func take(s *Setter) (time.Duration, bool) {
	select {
	case d := <-s.Changed():
		return d, true
	default:
		return 0, false
	}
}

func TestSetter(t *testing.T) {
	t.Run("two sets before a read deliver the second value only", func(t *testing.T) {
		s := NewSetter()
		s.Set(10 * time.Second)
		s.Set(20 * time.Second)
		if d, ok := take(s); !ok || d != 20*time.Second {
			t.Errorf("first read = %v, %v, want 20s, true", d, ok)
		}
		if d, ok := take(s); ok {
			t.Errorf("second read = %v, want nothing", d)
		}
	})

	t.Run("a non-positive interval delivers nothing", func(t *testing.T) {
		s := NewSetter()
		s.Set(0)
		s.Set(-1)
		if d, ok := take(s); ok {
			t.Errorf("read after Set(0) and Set(-1) = %v, want nothing", d)
		}
	})

	t.Run("a non-positive interval leaves a waiting value in place", func(t *testing.T) {
		s := NewSetter()
		s.Set(10 * time.Second)
		s.Set(0)
		s.Set(-time.Second)
		if d, ok := take(s); !ok || d != 10*time.Second {
			t.Errorf("read = %v, %v, want 10s, true", d, ok)
		}
	})

	t.Run("a set after a read is delivered", func(t *testing.T) {
		s := NewSetter()
		s.Set(10 * time.Second)
		take(s)
		s.Set(30 * time.Second)
		if d, ok := take(s); !ok || d != 30*time.Second {
			t.Errorf("read = %v, %v, want 30s, true", d, ok)
		}
	})

	t.Run("a value set before the first Changed waits there", func(t *testing.T) {
		s := NewSetter()
		s.Set(10 * time.Second)
		first := s.Changed()
		if s.Changed() != first {
			t.Fatal("Changed returned two channels, want the same one")
		}
		if d := <-first; d != 10*time.Second {
			t.Errorf("read = %v, want 10s", d)
		}
	})

	t.Run("the zero value is ready to use", func(t *testing.T) {
		var s Setter
		s.Set(5 * time.Second)
		if d, ok := take(&s); !ok || d != 5*time.Second {
			t.Errorf("read = %v, %v, want 5s, true", d, ok)
		}
	})

	t.Run("a nil setter ignores Set and never delivers", func(t *testing.T) {
		var s *Setter
		s.Set(5 * time.Second)
		if ch := s.Changed(); ch != nil {
			t.Errorf("Changed() = %v, want a nil channel", ch)
		}
	})

	t.Run("concurrent sets without a reader never block", func(t *testing.T) {
		s := NewSetter()
		var wg sync.WaitGroup
		for g := range 8 {
			wg.Go(func() {
				for i := range 100 {
					s.Set(time.Duration(g*100+i+1) * time.Millisecond)
				}
			})
		}
		wg.Wait()
		if _, ok := take(s); !ok {
			t.Error("no value waiting after 800 sets, want the last one")
		}
		if d, ok := take(s); ok {
			t.Errorf("second read = %v, want nothing: one value waits at most", d)
		}
	})
}

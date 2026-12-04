package audit

import (
	"errors"
	"sync"
)

type queueJob struct {
	entry *Entry
}

type boundedQueue struct {
	mu       sync.Mutex
	ch       chan queueJob
	overflow []queueJob
	closed   bool
	space    *sync.Cond
}

func newBoundedQueue(capacity int) *boundedQueue {
	q := &boundedQueue{ch: make(chan queueJob, capacity)}
	q.space = sync.NewCond(&q.mu)
	return q
}

func (q *boundedQueue) push(entry *Entry) (bool, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for !q.closed && len(q.overflow) >= cap(q.ch) {
		q.space.Wait()
	}
	if q.closed {
		return false, errors.New("audit: queue is closed")
	}
	job := queueJob{entry: entry}
	select {
	case q.ch <- job:
		return false, nil
	default:
		q.overflow = append(q.overflow, job)
		return true, nil
	}
}

func (q *boundedQueue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.closed = true
	close(q.ch)
	q.space.Broadcast()
}

func (q *boundedQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.ch) + len(q.overflow)
}

func (q *boundedQueue) channelLen() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.ch)
}

func (q *boundedQueue) popOverflow() (queueJob, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.overflow) == 0 {
		return queueJob{}, false
	}
	job := q.overflow[0]
	q.overflow[0] = queueJob{}
	q.overflow = q.overflow[1:]
	q.space.Signal()
	return job, true
}

func (q *boundedQueue) overflowLen() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.overflow)
}

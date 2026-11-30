package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// The Python modules own the router's existing transactional rules and rollback.
// The service passes secrets via stdin and never interprets client input as a command.
var newWorkerCommand = bridgeCommand

func bridgeCommand(ctx context.Context, state, operation string, data M) (*exec.Cmd, error) {
	binary, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, "/opt/bin/python3", "-B", "-m", "panel.go_bridge", state)
	cmd.Dir = filepath.Dir(binary)
	cmd.Env = append(os.Environ(), "PYTHONNOUSERSITE=1", "PYTHONPATH=", "PYTHONDONTWRITEBYTECODE=1")
	cmd.Stdin = bytes.NewReader(jsonBytes(M{"operation": operation, "data": data}))
	return cmd, nil
}

type workerReply struct {
	Result  json.RawMessage `json:"result"`
	Message string          `json:"error"`
	Status  int             `json:"status"`
}

func readWorker(r io.Reader, out any) error {
	var response workerReply
	if err := json.NewDecoder(io.LimitReader(r, 16<<20)).Decode(&response); err != nil {
		return E("Не удалось получить ответ от модуля управления роутером.", 503)
	}
	if response.Status >= 400 && response.Status <= 599 {
		return E(response.Message, response.Status)
	}
	if out != nil && (len(response.Result) == 0 || json.Unmarshal(response.Result, out) != nil) {
		return E("Некорректный ответ модуля управления роутером.", 502)
	}
	return nil
}

var helperSlots = make(chan struct{}, 2)

func invokeHelper(state, operation string, data M, out any) error {
	select {
	case helperSlots <- struct{}{}:
	case <-time.After(20 * time.Second):
		return E("Панель занята. Повторите через несколько секунд.", 503)
	}
	defer func() { <-helperSlots }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return requestWorker(ctx, state, operation, data, out)
}

func requestWorker(ctx context.Context, state, operation string, data M, out any) error {
	cmd, err := newWorkerCommand(ctx, state, operation, data)
	if err != nil {
		return err
	}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		return E("Не удалось запустить модуль управления роутером.", 503)
	}
	replyErr := readWorker(pipe, out)
	pipe.Close()
	if err = cmd.Wait(); err != nil && replyErr == nil {
		return E("Ошибка модуля управления роутером.", 503)
	}
	return replyErr
}

func (s *Service) plan(fields M) (M, error) {
	if params, exists := fields["params"]; exists {
		if _, ok := params.(M); !ok {
			return nil, E("Параметры должны быть объектом")
		}
	}
	var reply struct {
		Public  M
		Private M
	}
	if err := invokeHelper(s.state, "plan", fields, &reply); err != nil {
		return nil, err
	}
	id := gs(reply.Public, "id")
	if !planIDRE.MatchString(id) || reply.Private == nil {
		return nil, E("Некорректный предварительный просмотр", 502)
	}
	if err := s.rememberPlan(id, &Plan{record: reply.Private, expires: time.Now().Add(180 * time.Second)}); err != nil {
		return nil, err
	}
	return reply.Public, nil
}

func (s *Service) apply(id string) (M, error) {
	if !planIDRE.MatchString(id) {
		return nil, E("Не найден предварительный просмотр", 404)
	}
	if !s.jobs.lock.TryLock() {
		return nil, E("Другая операция ещё выполняется", 409)
	}
	s.plansMu.Lock()
	plan := s.plans[id]
	delete(s.plans, id)
	s.plansMu.Unlock()
	if plan == nil || !plan.expires.After(time.Now()) {
		s.jobs.lock.Unlock()
		return nil, E("Предварительный просмотр истёк. Проверьте изменения ещё раз.", 409)
	}
	// Do not cancel an accepted operation when the browser disconnects.
	cmd, err := newWorkerCommand(context.Background(), s.state, "apply", M{"id": id, "record": plan.record})
	if err != nil {
		s.jobs.lock.Unlock()
		return nil, err
	}
	pipe, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		s.jobs.lock.Unlock()
		return nil, E("Не удалось запустить операцию", 503)
	}
	var job M
	err = readWorker(pipe, &job)
	pipe.Close()
	go func() {
		_ = cmd.Wait()
		s.ts.invalidate()
		s.jobs.lock.Unlock()
	}()
	return job, err
}

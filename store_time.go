package browser

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

func unixNanoseconds(value time.Time) (int64, error) {
	n := value.UnixNano()
	if !time.Unix(0, n).Equal(value) {
		return 0, errors.New("timestamp is outside nanosecond range")
	}
	return n, nil
}

type nanosecondRow struct {
	row *sql.Row
	err error
}

// Scan uses exact integer database conversions. In particular neither generation,
// login lineage nor signed identity claims pass through map[string]any/float64.
func (row nanosecondRow) Scan(dest ...any) error {
	if row.err != nil {
		return row.err
	}
	values := append([]any(nil), dest...)
	finish := make([]func(), 0)
	for i, target := range dest {
		switch out := target.(type) {
		case *time.Time:
			n := new(int64)
			values[i] = n
			finish = append(finish, func() { *out = time.Unix(0, *n).UTC() })
		case *sql.NullTime:
			n := new(sql.NullInt64)
			values[i] = n
			finish = append(finish, func() {
				*out = sql.NullTime{Valid: n.Valid}
				if n.Valid {
					out.Time = time.Unix(0, n.Int64).UTC()
				}
			})
		}
	}
	if err := row.row.Scan(values...); err != nil {
		return err
	}
	for _, apply := range finish {
		apply()
	}
	return nil
}

func loadNanosecondSession(row nanosecondRow) (session, error) {
	var v session
	var proof []byte
	var fresh sql.NullTime
	if err := row.Scan(&v.ID, &v.Generation, &v.Status, &v.CSRF, &proof,
		&fresh, &v.AbsoluteUntil, &v.Cipher, &v.RefreshState, &v.Owner); err != nil {
		return session{}, err
	}
	v.FreshUntil = fresh.Time
	if len(proof) > 0 {
		var p storedProof
		if json.Unmarshal(proof, &p) != nil {
			return session{}, errors.New("invalid stored proof")
		}
		v.Proof = &p.Identity
		v.LoginGeneration = p.LoginGeneration
	}
	return v, nil
}

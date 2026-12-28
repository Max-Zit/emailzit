package helper

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// Before a rollback puts the database backup back, EmailZit's part of the
// public schema is emptied.
//
// pg_restore --clean drops only what the backup itself holds. A version
// whose migrations created a new table, and which then did not come up,
// would leave that table behind while the list of applied migrations goes
// back to the old state: the next update runs the same migration again,
// stops at "already exists" and rolls back again, every time, until
// somebody repairs the database by hand. Worse, an old table the new one
// points to cannot be dropped at all, so the restore of its rows fails too.
//
// So every table, view and sequence in the public schema that belongs to
// the console's own database user is dropped first - the old tables and the
// ones the failed version created alike. What another user owns stays, and
// nothing is dropped with CASCADE: an object of another program that
// depends on an EmailZit table makes the rollback stop with an error
// instead of being quietly removed with it. The tables go in one statement
// and the sequences in one, so objects that point at each other go
// together without CASCADE.
const resetSchemaSQL = `DO $$
DECLARE
    r record;
    list text;
BEGIN
    FOR r IN
        SELECT c.relkind AS kind,
               quote_ident(n.nspname) || '.' || quote_ident(c.relname) AS q
          FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public' AND c.relkind IN ('v', 'm')
           AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
         ORDER BY c.relname
    LOOP
        IF r.kind = 'v' THEN
            EXECUTE 'DROP VIEW IF EXISTS ' || r.q;
        ELSE
            EXECUTE 'DROP MATERIALIZED VIEW IF EXISTS ' || r.q;
        END IF;
    END LOOP;
    SELECT string_agg(quote_ident(n.nspname) || '.' || quote_ident(c.relname), ', ' ORDER BY c.relname)
      INTO list
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
       AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user);
    IF list IS NOT NULL THEN
        EXECUTE 'DROP TABLE IF EXISTS ' || list;
    END IF;
    SELECT string_agg(quote_ident(n.nspname) || '.' || quote_ident(c.relname), ', ' ORDER BY c.relname)
      INTO list
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public' AND c.relkind = 'S'
       AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user);
    IF list IS NOT NULL THEN
        EXECUTE 'DROP SEQUENCE IF EXISTS ' || list;
    END IF;
END $$;`

// resetSchema runs resetSchemaSQL as the console's database user, in one
// transaction: either the schema is empty afterwards or nothing changed.
func (h *Helper) resetSchema(ctx context.Context, dbURL string) error {
	args := []string{"-v", "ON_ERROR_STOP=1", "--single-transaction", "-q", "-c", resetSchemaSQL}
	var cmd *exec.Cmd
	if db, sock, ok := socketDB(dbURL); ok {
		ra := append([]string{"-u", "emailzit", "--", "psql", "-h", sock, "-d", db}, args...)
		cmd = exec.CommandContext(ctx, "runuser", ra...) // #nosec G204 -- fixed program, our own statement
	} else {
		env, err := pgEnv(dbURL)
		if err != nil {
			return err
		}
		cmd = exec.CommandContext(ctx, "psql", args...) // #nosec G204 -- fixed program, our own statement
		cmd.Env = env
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("emptying the schema: %v: %s", err, lastLines(string(out), 3))
	}
	return nil
}

// readableDump proves that the backup can be read before anything is
// dropped. If it cannot, the rollback stops with the database untouched.
func readableDump(ctx context.Context, path string) error {
	cmd := exec.CommandContext(ctx, "pg_restore", "--list", path) // #nosec G204 -- fixed program, our own backup path
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("the database backup %s cannot be read: %v: %s", path, err, lastLines(string(out), 3))
	}
	if !strings.Contains(string(out), ";") {
		return fmt.Errorf("the database backup %s holds nothing", path)
	}
	return nil
}

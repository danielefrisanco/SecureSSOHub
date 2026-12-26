require "rails_helper"

# The hub's own database role (TASK-033), created for real: PostgreSQL makes and
# drops roles inside a transaction, so nothing outlives an example.
RSpec.describe AppDatabaseRole do
  let(:connection) { ActiveRecord::Base.connection }
  let(:name) { "hub role-spec" } # a name that needs quoting
  let(:password) { %q(p'w"d #1) }
  let(:owner) { connection.select_value("SELECT current_user") }

  def apply(name: self.name, password: self.password)
    described_class.new(name: name, password: password, connection: connection).apply
  end

  def as_role
    connection.transaction(requires_new: true) do
      connection.execute("SET LOCAL ROLE #{connection.quote_column_name(name)}")
      yield
    ensure
      connection.execute("RESET ROLE") unless connection.raw_connection.transaction_status == PG::PQTRANS_INERROR
    end
  end

  def insert_event
    as_role { connection.execute("INSERT INTO audit_events (event, created_at) VALUES ('user.signed_in', now())") }
  end

  it "may add to the audit log and read it" do
    apply
    expect { insert_event }.to change { as_role { AuditEvent.count } }.by(1)
  end

  it "may not change, delete or empty the audit log" do
    apply
    insert_event

    ["UPDATE audit_events SET event = 'x'", "UPDATE audit_events SET ip = NULL", "DELETE FROM audit_events",
     "TRUNCATE audit_events"].each do |statement|
      expect { as_role { connection.execute(statement) } }
        .to raise_error(ActiveRecord::StatementInvalid, /permission denied for table audit_events/)
    end
  end

  it "may read and write the hub's other data, but not the schema or its bookkeeping" do
    apply
    user = create(:user)
    as_role { user.update!(name: "Ada") }
    expect(user.reload.name).to eq("Ada")
    expect { as_role { create(:user).destroy! } }.not_to raise_error

    ["DELETE FROM schema_migrations", "ALTER TABLE users ADD COLUMN x int", "CREATE TABLE x (id int)",
     "DROP TABLE audit_events"].each do |statement|
      expect { as_role { connection.execute(statement) } }
        .to raise_error(ActiveRecord::StatementInvalid, /permission denied|must be owner/)
    end
  end

  it "takes back rights the role should not have, and can run again" do
    apply
    connection.execute("GRANT ALL ON audit_events TO #{connection.quote_column_name(name)}")
    expect(as_role { described_class.violations(connection) })
      .to eq(%w[UPDATE DELETE TRUNCATE].map { |privilege| "#{name} may #{privilege} audit_events" })

    apply
    expect(as_role { described_class.violations(connection) }).to be_empty
  end

  it "sets the password as a SCRAM verifier, never in a statement or the log" do
    statements = []
    subscriber = ->(event) { statements << event.payload[:sql] }
    ActiveSupport::Notifications.subscribed(subscriber, "sql.active_record") { apply }

    expect(statements.join).to include("LOGIN PASSWORD 'SCRAM-SHA-256$")
    expect(statements.join).not_to include("#1")
  end

  it "refuses the owner of the tables, a superuser and a missing password" do
    expect { apply(name: owner) }.to raise_error(described_class::Error, /owns/)
    connection.execute("CREATE ROLE hub_spec_super SUPERUSER")
    expect { apply(name: "hub_spec_super") }.to raise_error(described_class::Error, /superuser/)
    expect { apply(password: "") }.to raise_error(described_class::Error, /needs a name and a password/)
  end

  describe ".violations" do
    it "sees a superuser, and a column that may be updated" do
      expect(described_class.violations(connection)).to eq(["#{owner} is a superuser"])

      apply
      connection.execute("GRANT UPDATE (ip) ON audit_events TO #{connection.quote_column_name(name)}")
      expect(as_role { described_class.violations(connection) }).to eq(["#{name} may UPDATE audit_events"])
    end

    it "sees a role that can act as the owner" do
      apply
      role = connection.quote_column_name(name)
      connection.execute("CREATE ROLE hub_spec_owner")
      connection.execute("ALTER TABLE audit_events OWNER TO hub_spec_owner")
      connection.execute("GRANT hub_spec_owner TO #{role}")
      expect(as_role { described_class.violations(connection) })
        .to include("#{name} owns audit_events, or can act as its owner")
    end
  end
end

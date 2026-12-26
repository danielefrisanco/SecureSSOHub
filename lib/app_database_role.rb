# The database role the running hub connects as (TASK-033). It reads and writes
# the hub's data but does not own it: it cannot change the schema, and on the
# audit log it may only INSERT and SELECT, so not even a compromised hub can
# rewrite what happened. Migrations run as the owner of the tables instead
# (`bin/rails hub:db:prepare`).
#
# `apply` runs after every migration and leaves the role with exactly the rights
# below, whatever it had before. A table that no deploy has granted yet is out
# of the role's reach: a forgotten step fails visibly rather than open.
class AppDatabaseRole
  class Error < StandardError; end

  APPEND_ONLY = %w[audit_events].freeze
  # Rails' own bookkeeping, which only migrations write.
  READ_ONLY = %w[schema_migrations ar_internal_metadata].freeze

  # What the role may do with a table.
  #
  # @return [Array<String>] SQL privileges
  def self.privileges_on(table)
    return %w[SELECT INSERT] if APPEND_ONLY.include?(table)
    return %w[SELECT] if READ_ONLY.include?(table)

    %w[SELECT INSERT UPDATE DELETE]
  end

  # Why the role of this connection could tamper with the audit log.
  #
  # @return [Array<String>] empty when it cannot
  def self.violations(connection)
    role = connection.select_value("SELECT current_user")
    return ["#{role} is a superuser"] if superuser?(connection, role)

    APPEND_ONLY.flat_map do |table|
      found = %w[UPDATE DELETE TRUNCATE].select { |privilege| allowed?(connection, table, privilege) }
      found.map! { |privilege| "#{role} may #{privilege} #{table}" }
      found << "#{role} owns #{table}, or can act as its owner" if owner?(connection, table)
      found
    end
  end

  def self.superuser?(connection, role)
    connection.select_value("SELECT rolsuper FROM pg_roles WHERE rolname = #{connection.quote(role)}") == true
  end

  # UPDATE can also be granted on single columns.
  def self.allowed?(connection, table, privilege)
    name = connection.quote(table)
    return true if connection.select_value("SELECT has_table_privilege(#{name}, '#{privilege}')")

    privilege == "UPDATE" && connection.select_value("SELECT has_any_column_privilege(#{name}, 'UPDATE')")
  end

  def self.owner?(connection, table)
    connection.select_value(<<~SQL.squish)
      SELECT pg_has_role(relowner, 'MEMBER') FROM pg_class WHERE oid = #{connection.quote(table)}::regclass
    SQL
  end
  private_class_method :allowed?, :owner?

  # @param name [String] the role
  # @param password [String] its password, set again on every run (rotation is a deploy)
  # @param connection [ActiveRecord::ConnectionAdapters::PostgreSQLAdapter] as the tables' owner
  def initialize(name:, password:, connection:)
    raise Error, "the app's database role needs a name and a password" if name.blank? || password.blank?

    @name = name
    @password = password
    @connection = connection
  end

  # Creates the role if needed and sets its password and rights, all or nothing:
  # a hub that is running meanwhile never sees a state in between.
  def apply
    connection.transaction do
      refuse_privileged_role
      create_or_update_role
      grant_rights
    end
  end

  private

  attr_reader :name, :connection

  def refuse_privileged_role
    if name == connection.select_value("SELECT current_user")
      raise Error, "#{name} owns the tables: the hub must connect as a role of its own"
    end
    raise Error, "#{name} is a superuser: rights do not bind it" if self.class.superuser?(connection, name)
  end

  def create_or_update_role
    exists = connection.select_value("SELECT 1 FROM pg_roles WHERE rolname = #{connection.quote(name)}")
    execute "#{exists ? 'ALTER' : 'CREATE'} ROLE #{role} LOGIN PASSWORD #{connection.quote(password_verifier)}"
  end

  # Hashed here, so the password itself is in no statement a server could log.
  def password_verifier
    connection.raw_connection.encrypt_password(@password, name, "scram-sha-256")
  end

  def grant_rights
    execute "GRANT CONNECT ON DATABASE #{connection.quote_table_name(connection.current_database)} TO #{role}"
    execute "GRANT USAGE ON SCHEMA public TO #{role}"
    execute "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM #{role}"
    connection.tables.each do |table|
      rights = self.class.privileges_on(table).join(", ")
      execute "GRANT #{rights} ON #{connection.quote_table_name(table)} TO #{role}"
    end
    execute "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO #{role}"
  end

  def role
    connection.quote_column_name(name)
  end

  # Named "SCHEMA" so Active Record leaves the statement out of its debug log.
  def execute(sql)
    connection.execute(sql, "SCHEMA")
  end
end

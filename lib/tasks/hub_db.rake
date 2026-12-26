# Operator tooling for the production database (see README "Production deployment").
namespace :hub do
  namespace :db do
    desc "Create or migrate the database as its owner, then give the app's own role its rights"
    task prepare: "db:prepare" do
      AppDatabaseRole.new(name: ENV.fetch("APP_DATABASE_ROLE", nil), password: ENV.fetch("APP_DATABASE_PASSWORD", nil),
                          connection: ActiveRecord::Base.connection).apply
      puts "#{ENV.fetch('APP_DATABASE_ROLE')} may read and write the hub's data, and only add to the audit log"
    end

    desc "Check that the role the hub connects as cannot change the audit log"
    task check: :environment do
      violations = AppDatabaseRole.violations(ActiveRecord::Base.connection)
      abort "The audit log is not protected: #{violations.join('; ')}" if violations.any?

      puts "The audit log is append-only for #{ActiveRecord::Base.connection.select_value('SELECT current_user')}"
    end
  end
end

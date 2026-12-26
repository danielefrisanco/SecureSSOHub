# syntax = docker/dockerfile:1

# Make sure RUBY_VERSION matches the Ruby version in .ruby-version and Gemfile
ARG RUBY_VERSION=3.4.13
FROM registry.docker.com/library/ruby:$RUBY_VERSION-slim as base

# Rails app lives here
WORKDIR /rails

# Set production environment
ENV RAILS_ENV="production" \
    BUNDLE_DEPLOYMENT="1" \
    BUNDLE_PATH="/usr/local/bundle" \
    BUNDLE_WITHOUT="development"


# Throw-away build stage to reduce size of final image
FROM base as build

# Install packages needed to build gems
RUN apt-get update -qq && \
    apt-get install --no-install-recommends -y build-essential git libpq-dev libvips pkg-config

# Install application gems
COPY Gemfile Gemfile.lock ./
RUN bundle install && \
    rm -rf ~/.bundle/ "${BUNDLE_PATH}"/ruby/*/cache "${BUNDLE_PATH}"/ruby/*/bundler/gems/*/.git && \
    bundle exec bootsnap precompile --gemfile

# Copy application code
COPY . .

# Precompile bootsnap code for faster boot times
RUN bundle exec bootsnap precompile app/ lib/

# Precompile assets without production configuration: SECRET_KEY_BASE_DUMMY
# skips the signing-key requirement; HUB_ISSUER, REDIS_URL, SMTP_ADDRESS and
# MAILER_FROM get reserved (.invalid) placeholders (the cache and the mail
# server are reached lazily, so nothing dials them). The runtime container
# still needs the real values to boot.
RUN SECRET_KEY_BASE_DUMMY=1 \
    HUB_ISSUER=https://asset-precompile.invalid \
    REDIS_URL=redis://asset-precompile.invalid:6379/0 \
    SMTP_ADDRESS=smtp.asset-precompile.invalid \
    MAILER_FROM=no-reply@asset-precompile.invalid \
    ./bin/rails assets:precompile


# Final stage for app image
FROM base

# Install packages needed for deployment
RUN apt-get update -qq && \
    apt-get install --no-install-recommends -y curl libvips postgresql-client && \
    rm -rf /var/lib/apt/lists /var/cache/apt/archives

# Copy built artifacts: gems, application
COPY --from=build /usr/local/bundle /usr/local/bundle
COPY --from=build /rails /rails

# Run and own only the runtime files as a non-root user for security
RUN useradd rails --create-home --shell /bin/bash && \
    chown -R rails:rails db log storage tmp
USER rails:rails

# Entrypoint prepares the database.
ENTRYPOINT ["/rails/bin/docker-entrypoint"]

# Start the server by default, this can be overwritten at runtime. Puma directly:
# `rails server` prints a banner that is not JSON, and refuses to start after a
# crash because of the pid file it left behind.
EXPOSE 3000
CMD ["bundle", "exec", "puma", "-C", "config/puma.rb"]

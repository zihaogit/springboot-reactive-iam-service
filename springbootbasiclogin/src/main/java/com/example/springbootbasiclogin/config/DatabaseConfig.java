package com.example.springbootbasiclogin.config;

import com.example.springbootbasiclogin.util.ZonedDateTimeConverterUtil;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationRegistry;
import io.r2dbc.proxy.core.QueryExecutionInfo;
import io.r2dbc.proxy.listener.ProxyExecutionListener;
import io.r2dbc.spi.ConnectionFactory;
import lombok.extern.slf4j.Slf4j;
import org.flywaydb.core.Flyway;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.r2dbc.autoconfigure.ProxyConnectionFactoryCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.auditing.DateTimeProvider;
import org.springframework.data.r2dbc.config.EnableR2dbcAuditing;
import org.springframework.data.r2dbc.convert.R2dbcCustomConversions;
import org.springframework.data.r2dbc.dialect.DialectResolver;
import org.springframework.data.r2dbc.dialect.R2dbcDialect;
import org.springframework.r2dbc.connection.R2dbcTransactionManager;
import org.springframework.transaction.ReactiveTransactionManager;
import org.springframework.transaction.reactive.TransactionalOperator;

import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

@Configuration
@EnableR2dbcAuditing(dateTimeProviderRef = "zonedDateTimeProvider")
@Slf4j
public class DatabaseConfig {

    @Bean
    public DateTimeProvider zonedDateTimeProvider(ZoneId zoneId) {
        return () -> Optional.of(ZonedDateTime.now(zoneId));
    }

    @Bean(initMethod = "migrate")
    @ConditionalOnProperty(name = "spring.flyway.enabled", havingValue = "true", matchIfMissing = true)
    public Flyway flyway(ApplicationPropertiesConfig applicationProperties) {
        ApplicationPropertiesConfig.FlywayProperties flywayProperties = applicationProperties.getSpring().getFlyway();

        return Flyway.configure()
                .dataSource(
                        flywayProperties.getUrl(),
                        flywayProperties.getUsername(),
                        flywayProperties.getPassword()
                )
                .locations(flywayProperties.getLocations().toArray(String[]::new))
                .baselineOnMigrate(flywayProperties.getBaselineOnMigrate())
                .ignoreMigrationPatterns("*:missing")
                .load();
    }

    @Bean
    public ReactiveTransactionManager reactiveTransactionManager(ConnectionFactory connectionFactory) {
        return new R2dbcTransactionManager(connectionFactory);
    }

    @Bean
    public TransactionalOperator transactionalOperator(ReactiveTransactionManager transactionManager) {
        return TransactionalOperator.create(transactionManager);
    }

    @Bean
    public R2dbcCustomConversions r2dbcCustomConversions(ConnectionFactory connectionFactory, ZoneId zoneId) {
        R2dbcDialect dialect = DialectResolver.getDialect(connectionFactory);
        List<Object> converters = new ArrayList<>(dialect.getConverters());
        converters.addAll(ZonedDateTimeConverterUtil.getConvertersToRegister(zoneId));
        return R2dbcCustomConversions.of(dialect, converters);
    }

    /**
     * Customizes Spring Boot 4's auto-configured r2dbc-proxy ConnectionFactory decorator to emit
     * Micrometer timers and tracing observations without replacing the ConnectionPool bean.
     */
    @Bean
    public ProxyConnectionFactoryCustomizer r2dbcObservabilityCustomizer(
            ObjectProvider<MeterRegistry> meterRegistryProvider,
            ObjectProvider<ObservationRegistry> observationRegistryProvider) {
        return builder -> builder.listener(new ProxyExecutionListener() {
            @Override
            public void beforeQuery(QueryExecutionInfo execInfo) {
                ObservationRegistry obsRegistry = observationRegistryProvider.getIfAvailable();
                if (obsRegistry != null) {
                    String operation = extractSqlOperation(execInfo);
                    Observation obs = Observation.start("r2dbc.query", obsRegistry)
                            .lowCardinalityKeyValue("db.system", "postgresql")
                            .lowCardinalityKeyValue("db.operation", operation);
                    execInfo.getValueStore().put("micrometer.observation", obs);
                }
            }

            @Override
            public void afterQuery(QueryExecutionInfo execInfo) {
                String operation = extractSqlOperation(execInfo);
                String outcome = execInfo.isSuccess() ? "success" : "error";
                Observation obs = execInfo.getValueStore().get("micrometer.observation", Observation.class);
                if (obs != null) {
                    obs.lowCardinalityKeyValue("outcome", outcome);
                    if (execInfo.getThrowable() != null) {
                        obs.error(execInfo.getThrowable());
                    }
                    obs.stop();
                }
                MeterRegistry registry = meterRegistryProvider.getIfAvailable();
                if (registry != null && execInfo.getExecuteDuration() != null) {
                    Timer.builder("r2dbc_query_duration_seconds")
                            .tag("operation", operation)
                            .tag("outcome", outcome)
                            .register(registry)
                            .record(execInfo.getExecuteDuration().toNanos(), TimeUnit.NANOSECONDS);
                }
            }
        });
    }

    private static String extractSqlOperation(QueryExecutionInfo execInfo) {
        if (execInfo.getQueries() == null || execInfo.getQueries().isEmpty()) {
            return "OTHER";
        }
        String sql = execInfo.getQueries().get(0).getQuery();
        if (sql == null || sql.isBlank()) {
            return "OTHER";
        }
        String trimmed = sql.trim().toUpperCase(Locale.ROOT);
        int spaceIdx = trimmed.indexOf(' ');
        String verb = spaceIdx > 0 ? trimmed.substring(0, spaceIdx) : trimmed;
        return switch (verb) {
            case "SELECT", "INSERT", "UPDATE", "DELETE" -> verb;
            default -> "OTHER";
        };
    }
}

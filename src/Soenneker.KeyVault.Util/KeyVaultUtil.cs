using Azure;
using Azure.Core;
using Azure.Identity;
using Azure.Security.KeyVault.Certificates;
using Azure.Security.KeyVault.Secrets;
using Microsoft.Extensions.Configuration;
using Serilog;
using Serilog.Events;
using Soenneker.Enums.DeployEnvironment;
using Soenneker.Extensions.Configuration;
using Soenneker.Extensions.String;
using Soenneker.Extensions.Task;
using Soenneker.KeyVault.Util.Abstract;
using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace Soenneker.KeyVault.Util;

/// <inheritdoc cref="IKeyVaultUtil" />
public sealed class KeyVaultUtil : IKeyVaultUtil
{
    private static readonly SecretClientOptions _secretClientOptions = CreateSecretClientOptions();

    private readonly string? _tenantId;
    private readonly string? _clientId;
    private readonly string? _clientSecret;
    private readonly Uri _keyVaultUri;
    private CertificateClient? _certificateClient;

    private readonly Lazy<ClientSecretCredential> _clientSecretCredential;
    /// <summary>
    /// The secret client.
    /// </summary>
    public readonly Lazy<SecretClient> SecretClient;

    public KeyVaultUtil(IConfiguration configuration)
    {
        // Pull config ONCE (avoids repeated dictionary lookups and string allocations).
        _tenantId = configuration.GetStringStrict("Azure:TenantId");
        _clientId = configuration.GetStringStrict("Azure:AppRegistration:Id");
        _clientSecret = configuration.GetStringStrict("Azure:AppRegistration:Secret");
        var keyVaultUriString = configuration.GetStringStrict("Azure:KeyVault:Uri");
        _keyVaultUri = new Uri(keyVaultUriString, UriKind.Absolute);

        DeployEnvironment deployEnvironment = DeployEnvironment.FromValue(configuration.GetStringStrict("Environment"));

        // Log once; gate expensive Mask()/formatting behind level check.
        LogConfigurationIfEnabled(_tenantId, _clientId, _clientSecret, keyVaultUriString, deployEnvironment);

        _clientSecretCredential = new Lazy<ClientSecretCredential>(CreateCredential, isThreadSafe: true);
        SecretClient = new Lazy<SecretClient>(CreateSecretClient, isThreadSafe: true);
    }

    public KeyVaultUtil(string tenantId, string clientId, string clientSecret, string keyVaultUri, DeployEnvironment deployEnvironment)
    {
        _tenantId = tenantId;
        _clientId = clientId;
        _clientSecret = clientSecret;
        _keyVaultUri = new Uri(keyVaultUri, UriKind.Absolute);

        LogConfigurationIfEnabled(_tenantId, _clientId, _clientSecret, keyVaultUri, deployEnvironment);

        _clientSecretCredential = new Lazy<ClientSecretCredential>(CreateCredential, isThreadSafe: true);
        SecretClient = new Lazy<SecretClient>(CreateSecretClient, isThreadSafe: true);
    }

    private ClientSecretCredential CreateCredential() => new(_tenantId!, _clientId!, _clientSecret!);

    private SecretClient CreateSecretClient() => new(_keyVaultUri, _clientSecretCredential.Value, _secretClientOptions);

    private static SecretClientOptions CreateSecretClientOptions()
    {
        // Construct once and reuse; this is safe since we never mutate after creation.
        return new SecretClientOptions
        {
            Retry =
            {
                Delay = TimeSpan.FromSeconds(2),
                MaxDelay = TimeSpan.FromSeconds(16),
                MaxRetries = 5,
                Mode = RetryMode.Exponential
            }
        };
    }

    private static void LogConfigurationIfEnabled(string tenantId, string clientId, string clientSecret, string keyVaultUri,
        DeployEnvironment deployEnvironment)
    {
        if (!Log.IsEnabled(LogEventLevel.Information))
            return;

        Log.Information("---- {name} Configuration ----", nameof(KeyVaultUtil));
        Log.Information("ASPNETCORE_ENVIRONMENT => {environment}", deployEnvironment);
        Log.Information("Azure:KeyVault:Uri => {url}", keyVaultUri);
        Log.Information("Azure:TenantId => {tenantId}", tenantId);
        Log.Information("Azure:AppRegistration:Id => {clientId}", clientId);

        Log.Information("Azure:AppRegistration:Secret => {clientSecret}", clientSecret.Mask());

        Log.Information("-------------------------------------");
    }

    public async ValueTask<KeyVaultSecret?> GetSecret(string name, CancellationToken cancellationToken = default)
    {
        if (Log.IsEnabled(LogEventLevel.Debug))
            Log.Debug("Getting Key Vault key \"{name}\" ...", name);

        try
        {
            Response<KeyVaultSecret> response = await SecretClient.Value.GetSecretAsync(name, cancellationToken: cancellationToken)
                                                                  .NoSync();

            return response.Value;
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            if (Log.IsEnabled(LogEventLevel.Warning))
                Log.Warning("Could not find secret \"{name}\" in Key Vault", name);

            return null;
        }
    }

    public async ValueTask SetSecret(string name, string value, Dictionary<string, string>? tags = null, CancellationToken cancellationToken = default)
    {
        if (Log.IsEnabled(LogEventLevel.Information))
            Log.Information("Setting Key Vault entry -> {name} ...", name);

        var secret = new KeyVaultSecret(name, value);

        if (tags is not null && tags.Count != 0)
        {
            // Avoid enumerator interface boxing by iterating KeyValuePair directly (Dictionary uses a struct enumerator).
            foreach (KeyValuePair<string, string> tag in tags)
                secret.Properties.Tags[tag.Key] = tag.Value;
        }

        await SecretClient.Value.SetSecretAsync(secret, cancellationToken)
                          .NoSync();
    }

    public ValueTask<KeyVaultCertificateWithPolicy> ImportCertificate(byte[] certificate, string password, string name, string subject,
        string keyVaultUri, CancellationToken cancellationToken = default) =>
        ImportCertificate(certificate, password, name, subject, keyVaultUri, exportable: false, cancellationToken);

    public async ValueTask<KeyVaultCertificateWithPolicy> ImportCertificate(byte[] certificate, string password, string name, string subject,
        string keyVaultUri, bool exportable, CancellationToken cancellationToken = default)
    {
        if (password.IsNullOrEmpty())
            throw new ArgumentException("A password is required for PFX certificate import", nameof(password));

        if (Log.IsEnabled(LogEventLevel.Information))
            Log.Information("Beginning to upload certificate to key vault {name}", keyVaultUri);

        var importOptions = new ImportCertificateOptions(name, certificate)
        {
            Policy = new CertificatePolicy(WellKnownIssuerNames.Self, subject)
            {
                ContentType = CertificateContentType.Pkcs12,
                Exportable = exportable
            },
            Password = password
        };

        CertificateClient certificateClient = GetCertificateClient(keyVaultUri);
        KeyVaultCertificateWithPolicy certificatePolicy = (await certificateClient.ImportCertificateAsync(importOptions, cancellationToken)
                                                                                   .NoSync()).Value;

        if (Log.IsEnabled(LogEventLevel.Debug))
            Log.Debug("Finished uploading certificate to key vault");

        return certificatePolicy;
    }

    private CertificateClient GetCertificateClient(string keyVaultUri)
    {
        // Only retain the configured vault. Other destinations may vary per import.
        if (!string.Equals(keyVaultUri, _keyVaultUri.OriginalString, StringComparison.Ordinal))
            return new CertificateClient(new Uri(keyVaultUri, UriKind.Absolute), _clientSecretCredential.Value);

        CertificateClient? cached = Volatile.Read(ref _certificateClient);
        if (cached is not null)
            return cached;

        var client = new CertificateClient(_keyVaultUri, _clientSecretCredential.Value);
        return Interlocked.CompareExchange(ref _certificateClient, client, null) ?? client;
    }
}

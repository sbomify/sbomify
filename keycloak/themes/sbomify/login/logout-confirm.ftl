<#import "template.ftl" as layout>
<#import "components.ftl" as components>
<@layout.registrationLayout; section>
    <#if section = "header">
        <#-- Header is handled in the info panel -->
    <#elseif section = "form">
        <div class="login-split-layout">
            <!-- Left Panel: Info -->
            <div class="info-panel">
                <div class="info-content">
                    <div class="brand-logo">
                        <@components.brandLogo />
                    </div>
                    <h1 class="info-title">${msg("doLogout")}</h1>
                </div>
            </div>

            <!-- Right Panel: Form -->
            <div class="form-panel">
                <div class="form-card">
                    <!-- Mobile Logo (hidden on desktop) -->
                    <div class="mobile-logo">
                        <@components.brandLogo />
                    </div>
                    <h2 class="form-title">${msg("logoutConfirmHeader")}</h2>

                    <#--
                      Keycloak shows this page when it cannot tell that the person asked to
                      sign out, so it waits for their answer. A sign-out from sbomify sends
                      the ID token of its session, and that skips the page.
                    -->
                    <form id="kc-logout-form" action="${url.logoutConfirmAction}" method="POST">
                        <input type="hidden" name="session_code" value="${logoutConfirm.code}">
                        <div class="form-actions">
                            <button class="btn-submit" name="confirmLogout" id="kc-logout" type="submit">${msg("doLogout")}</button>
                        </div>
                    </form>
                </div>
            </div>
        </div>
    </#if>
</@layout.registrationLayout>

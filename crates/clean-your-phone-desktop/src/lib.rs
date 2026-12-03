//! GPUI desktop presentation layer.
//!
//! This crate renders application-owned confirmation data. It does not authenticate users,
//! mint trust evidence, record approvals, or execute Android operations.

use clean_your_phone_app::{
    analysis::{CleanupPlan, CleanupPlanItem, PackageFinding},
    trust::TrustedConfirmationView,
};
use clean_your_phone_core::{
    AndroidDevice, AndroidDeviceInfo, AndroidPackage, AndroidPackageIdentity,
};
use gpui_kit::component::label::Label;
use gpui_kit::*;

const PRODUCT_NAME: &str = "CleanYourPhone";
const SHELL_NOTICE: &str = "Read-only workspace foundation — no device actions are available.";

pub struct DesktopShell;

impl Render for DesktopShell {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .size_full()
            .p_6()
            .gap_3()
            .child(Label::new(PRODUCT_NAME))
            .child(Label::new("Desktop workspace"))
            .child(Label::new(SHELL_NOTICE))
            .child(Label::new(
                "The trusted review component is available to application-owned wiring. Authentication, approval, and execution are not connected.",
            ))
    }
}

/// Read-only device and package workspace.
///
/// All data is supplied by the shared application layer. This component owns no ADB client,
/// network connection, trust provider, confirmation callback, or mutation interface.
pub struct DeviceDashboard {
    device: AndroidDevice,
    info: AndroidDeviceInfo,
    packages: Vec<AndroidPackage>,
    identities: Vec<AndroidPackageIdentity>,
    findings: Vec<PackageFinding>,
}

impl DeviceDashboard {
    pub fn new(
        device: AndroidDevice,
        info: AndroidDeviceInfo,
        packages: Vec<AndroidPackage>,
        identities: Vec<AndroidPackageIdentity>,
        findings: Vec<PackageFinding>,
    ) -> Self {
        Self {
            device,
            info,
            packages,
            identities,
            findings,
        }
    }
}

impl Render for DeviceDashboard {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let device_id = self.device.id.as_str().to_owned();
        let connection = format!("{:?}", self.device.state);
        let manufacturer = self.info.manufacturer.as_deref().unwrap_or("Unknown");
        let model = self.info.model.as_deref().unwrap_or("Unknown");
        let android_release = self.info.android_release.as_deref().unwrap_or("Unknown");
        let api = self
            .info
            .api_level
            .map_or_else(|| "Unknown".to_owned(), |v| v.to_string());
        let build = self.info.build_id.as_deref().unwrap_or("Unknown");
        let fingerprint = self.info.build_fingerprint.as_deref().unwrap_or("Unknown");
        let security_patch = self.info.security_patch.as_deref().unwrap_or("Unknown");
        let package_count = self.packages.len();
        let identity_count = self.identities.len();
        let finding_count = self.findings.len();

        div()
            .flex()
            .flex_col()
            .size_full()
            .p_6()
            .gap_3()
            .child(Label::new("Device overview"))
            .child(Label::new(format!("Device: {device_id}")))
            .child(Label::new(format!("Connection: {connection}")))
            .child(Label::new(format!("Manufacturer / model: {manufacturer} / {model}")))
            .child(Label::new(format!("Android: {android_release} (API {api})")))
            .child(Label::new(format!("Build ID: {build}")))
            .child(Label::new(format!("Build fingerprint: {fingerprint}")))
            .child(Label::new(format!("Security patch: {security_patch}")))
            .child(Label::new(format!(
                "Read-only observations: {package_count} packages, {identity_count} complete package identities, {finding_count} findings"
            )))
            .child(Label::new(
                "This view displays supplied observations only. Refreshing, approving, or changing a device is not available here.",
            ))
            .children(
                self.packages
                    .iter()
                    .map(|package| render_package_finding(package, self.findings.iter().find(|f| f.package_name == package.package_name))),
            )
            .children(self.identities.iter().map(render_package_identity))
    }
}

fn render_package_finding(
    package: &AndroidPackage,
    finding: Option<&PackageFinding>,
) -> impl IntoElement {
    let classification = finding
        .and_then(|item| item.classification.as_ref())
        .map_or_else(|| "Unknown".to_owned(), |value| format!("{value:?}"));
    let risk = finding
        .and_then(|item| item.risk)
        .map_or_else(|| "Unknown".to_owned(), |value| format!("{value:?}"));
    let status = finding
        .map(|item| format!("{:?}", item.status))
        .unwrap_or_else(|| "Not analyzed".to_owned());
    let confidence = finding
        .and_then(|item| item.confidence)
        .map_or_else(|| "Unknown".to_owned(), |value| format!("{value}%"));
    let rationale = finding
        .and_then(|item| item.rationale.as_deref())
        .unwrap_or("No reviewed rationale is available.");
    let candidate = finding.is_some_and(|item| item.plan_candidate);

    div()
        .flex()
        .flex_col()
        .p_3()
        .gap_2()
        .child(Label::new(format!("Package: {}", package.package_name)))
        .child(Label::new(format!("Origin: {:?}", package.origin)))
        .child(Label::new(format!("Finding status: {status}")))
        .child(Label::new(format!(
            "Classification / risk: {classification} / {risk}"
        )))
        .child(Label::new(format!("Confidence: {confidence}")))
        .child(Label::new(format!("Read-only plan candidate: {candidate}")))
        .child(Label::new(format!("Rationale: {rationale}")))
}

fn render_package_identity(identity: &AndroidPackageIdentity) -> impl IntoElement {
    let version_name = identity.version_name.as_deref().unwrap_or("Unknown");
    let signers = if identity.signer_sha256.is_empty() {
        "Unavailable".to_owned()
    } else {
        identity.signer_sha256.join(", ")
    };

    div()
        .flex()
        .flex_col()
        .p_3()
        .gap_2()
        .child(Label::new(format!(
            "Verified package identity: {}",
            identity.package_name
        )))
        .child(Label::new(format!(
            "Version: {} ({version_name})",
            identity.version_code
        )))
        .child(Label::new(format!(
            "Android user: {}",
            identity.android_user_id
        )))
        .child(Label::new(format!("Package app ID: {}", identity.app_uid)))
        .child(Label::new(format!(
            "Installed / enabled / hidden / suspended: {} / {} / {} / {}",
            identity.installed_for_user,
            identity.enabled_state,
            identity.hidden_for_user,
            identity.suspended_for_user
        )))
        .child(Label::new(format!("Code path: {}", identity.code_path)))
        .child(Label::new(format!(
            "APK paths: {}",
            identity.apk_paths.join(", ")
        )))
        .child(Label::new(format!("Signer SHA-256: {signers}")))
}

/// Read-only rendering of a cleanup proposal. This component has no confirmation or execution
/// action and does not replace the trusted native confirmation surface.
pub struct CleanupProposalReview {
    plan: CleanupPlan,
}

impl CleanupProposalReview {
    pub fn new(plan: CleanupPlan) -> Self {
        Self { plan }
    }
}

impl Render for CleanupProposalReview {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let plan_id = self.plan.plan_id.clone();
        let device_id = self.plan.device_id.as_str().to_owned();
        let created = self.plan.created_at_unix_ms;
        let executable = self.plan.is_executable;
        let item_count = self.plan.items.len();

        div()
            .flex()
            .flex_col()
            .size_full()
            .p_6()
            .gap_3()
            .child(Label::new("Cleanup proposal — read only"))
            .child(Label::new(format!("Plan: {plan_id}")))
            .child(Label::new(format!("Selected device: {device_id}")))
            .child(Label::new(format!("Created at (Unix ms): {created}")))
            .child(Label::new(format!("Proposed operations: {item_count}")))
            .child(Label::new(format!("Executable: {executable}")))
            .child(Label::new(
                "A proposal is not an approval. This view cannot confirm, cancel, or execute operations.",
            ))
            .children(self.plan.items.iter().map(render_plan_item))
    }
}

/// Read-only presentation of the exact immutable plan view created by the application layer.
///
/// The component deliberately has no Confirm action and cannot create a receipt or approval.
/// It is a rendering surface only; PR #78 is responsible for trusted coordinator integration.
pub struct ConfirmationReview {
    view: TrustedConfirmationView,
}

impl ConfirmationReview {
    pub fn new(view: TrustedConfirmationView) -> Self {
        Self { view }
    }
}

impl Render for ConfirmationReview {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let digest = self.view.plan_digest_sha256().to_owned();
        let device = self.view.device_id().as_str().to_owned();
        let executable = self.view.is_executable();
        let item_count = self.view.items().len();

        div()
            .flex()
            .flex_col()
            .size_full()
            .p_6()
            .gap_3()
            .child(Label::new("Review proposed cleanup plan"))
            .child(Label::new(format!("Selected device: {device}")))
            .child(Label::new(format!("Plan SHA-256: {digest}")))
            .child(Label::new(format!(
                "Proposed package operations: {item_count}"
            )))
            .child(Label::new(format!("Plan executable: {executable}")))
            .child(Label::new(
                "This screen displays a proposal only. Viewing it does not approve or execute it.",
            ))
            .children(self.view.items().iter().map(render_plan_item))
    }
}

fn render_plan_item(item: &CleanupPlanItem) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .p_3()
        .gap_2()
        .child(Label::new(format!("Package: {}", item.package_name)))
        .child(Label::new(format!(
            "Proposed action: {:?}",
            item.proposed_action
        )))
        .child(Label::new(format!(
            "Classification: {:?}",
            item.classification
        )))
        .child(Label::new(format!("Risk: {:?}", item.risk)))
        .child(Label::new(format!("Confidence: {}%", item.confidence)))
        .child(Label::new(format!("Rationale: {}", item.explanation)))
        .child(Label::new(format!(
            "Preconditions: {:?}",
            item.preconditions
        )))
        .child(Label::new(format!(
            "Policy decision: {:?}",
            item.policy_decision
        )))
        .child(Label::new(format!(
            "Evidence references: {:?}",
            item.evidence
        )))
        .child(Label::new(format!(
            "Requires separate user approval: {}",
            item.requires_user_approval
        )))
}

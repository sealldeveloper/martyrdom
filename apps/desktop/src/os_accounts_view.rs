//! Native, read-only OS account browser. This module owns UI state, not storage.
//!
//! The caller must send every returned request to a worker, preserving the exact
//! request in the result event. The worker maps `source_id` to the production
//! source-scoped account projection, never to an unscoped global search. Invoke
//! `apply_reply` on the UI thread and queue any follow-up requests it returns.
//! There is no HTTP client, cached fixture, or synchronous database access here.

use eframe::egui::{self, Color32};
use martyrdom_accounts::{
    AccountAttribute, AccountCredential, AccountCredentialSummary, AccountDetails, AccountQuery,
    AccountSummary, AssociatedObject, AssociationKind, AssociationQuery, AttributeQuery,
    AttributeValue, CredentialQuery, CredentialSecretDescriptor, CredentialSecretField, CursorPage,
    ExactProvenance, MAX_PAGE_LIMIT, MAX_SEARCH_BYTES, OpaqueCursor, SourceLocator,
    ValidationError,
};

const ERROR: Color32 = Color32::from_rgb(223, 98, 98);
const WARNING: Color32 = Color32::from_rgb(225, 170, 75);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AccountTab {
    #[default]
    Overview,
    Attributes,
    Associations,
    Credentials,
}

/// `source_id: None` means the current case's sources, not all cases.
/// Generation is unique per request for the lifetime of the view. Equality
/// fences the complete query (including cursor, limit and account) as well as
/// case/source and generation. An A → B → A selection cannot revive A's reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsAccountsRequest {
    pub generation: u128,
    pub case_id: String,
    pub source_id: Option<String>,
    pub operation: AccountOperation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountOperation {
    Search(AccountQuery),
    Detail {
        account_id: String,
    },
    Attributes(AttributeQuery),
    Associations(AssociationQuery),
    Credentials(CredentialQuery),
    RevealCredential {
        account_id: String,
        credential_id: String,
    },
}

#[derive(Debug)]
pub enum OsAccountsResponse {
    Accounts(CursorPage<AccountSummary>),
    Detail(Option<AccountDetails>),
    Attributes(CursorPage<AccountAttribute>),
    Associations(CursorPage<AssociatedObject>),
    Credentials(CursorPage<AccountCredentialSummary>),
    RevealedCredential(Option<AccountCredential>),
}

#[derive(Debug)]
struct PageState<T> {
    cursor: Option<OpaqueCursor>,
    page: Option<CursorPage<T>>,
    pending: Option<OsAccountsRequest>,
    error: Option<String>,
}

impl<T> Default for PageState<T> {
    fn default() -> Self {
        Self {
            cursor: None,
            page: None,
            pending: None,
            error: None,
        }
    }
}

#[derive(Debug, Default)]
pub struct OsAccountsView {
    scope: Option<(String, Option<String>)>,
    generation: u128,
    draft: String,
    query: AccountQuery,
    accounts: PageState<AccountSummary>,
    selected_id: Option<String>,
    tab: AccountTab,
    details: Option<AccountDetails>,
    detail_pending: Option<OsAccountsRequest>,
    detail_error: Option<String>,
    attributes: PageState<AccountAttribute>,
    associations: PageState<AssociatedObject>,
    credentials: PageState<AccountCredentialSummary>,
    selected_credential_id: Option<String>,
    credential_reveal_pending: Option<OsAccountsRequest>,
    credential_reveal_field: Option<String>,
    credential_copy_on_reveal: bool,
    revealed_credential: Option<AccountCredential>,
    pending_clipboard: Option<String>,
    last_copied_field: Option<(String, std::time::Instant)>,
    credential_reveal_error: Option<String>,
    input_error: Option<String>,
    refreshing_selection: bool,
    compact_details: bool,
}

impl OsAccountsView {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn selected_id(&self) -> Option<&str> {
        self.selected_id.as_deref()
    }

    pub fn query(&self) -> &AccountQuery {
        &self.query
    }

    pub fn tab(&self) -> AccountTab {
        self.tab
    }

    pub fn scope(&self) -> Option<(&str, Option<&str>)> {
        self.scope
            .as_ref()
            .map(|(case, source)| (case.as_str(), source.as_deref()))
    }

    /// Explicitly close the viewer on case deletion/deselection. Invalidates
    /// outstanding events, including requests for a scope reopened later.
    pub fn clear(&mut self) {
        self.generation = self
            .generation
            .checked_add(1)
            .expect("request generation exhausted");
        self.scope = None;
        self.draft.clear();
        self.query = AccountQuery::default();
        self.reset_pages();
        self.input_error = None;
    }

    /// Select a case and optional data source. A source switch discards all
    /// account/detail/child pages; a repeated selection is intentionally inert.
    pub fn select_scope(
        &mut self,
        case_id: &str,
        source_id: Option<&str>,
    ) -> Vec<OsAccountsRequest> {
        let next = (case_id.to_owned(), source_id.map(str::to_owned));
        if self.scope.as_ref() == Some(&next) {
            return vec![];
        }
        self.clear();
        if case_id.trim().is_empty() || source_id.is_some_and(|source| source.trim().is_empty()) {
            self.input_error = Some("Select a valid case and data source.".into());
            return vec![];
        }
        self.scope = Some(next);
        self.request_accounts().into_iter().collect()
    }

    /// Trims the exact search and bounds it in UTF-8 bytes. The optional realm
    /// and host filters are store-owned IDs; changing them restarts pagination.
    pub fn set_search(
        &mut self,
        search: &str,
        realm_id: Option<String>,
        host_id: Option<String>,
    ) -> Result<Vec<OsAccountsRequest>, ValidationError> {
        let query = AccountQuery {
            search: search.to_owned(),
            realm_id,
            host_id,
            cursor: None,
            limit: self.query.limit,
        }
        .normalized()?;
        self.draft = query.search.clone();
        self.input_error = None;
        self.query = query;
        self.accounts = PageState::default();
        self.reset_selection();
        Ok(self.request_accounts().into_iter().collect())
    }

    pub fn set_page_size(&mut self, limit: u16) -> Vec<OsAccountsRequest> {
        let limit = limit.clamp(1, MAX_PAGE_LIMIT);
        if self.query.limit == limit {
            return vec![];
        }
        self.query.limit = limit;
        self.accounts = PageState::default();
        self.reset_selection();
        self.request_accounts().into_iter().collect()
    }

    pub fn refresh(&mut self) -> Vec<OsAccountsRequest> {
        if self.accounts.pending.is_some() {
            return vec![];
        }
        // Keep the page, cursor, selected identity, detail, and any active
        // reveal during a same-scope background refresh. The returned page
        // will retain the reveal if the same account and credential remain
        // present, and clear it if they disappear; scope switches still clear.
        self.refreshing_selection = true;
        self.request_accounts().into_iter().collect()
    }

    pub fn select_account(&mut self, account_id: &str) -> Option<OsAccountsRequest> {
        if self.selected_id.as_deref() == Some(account_id) {
            return None;
        }
        // An externally supplied ID is not proof of membership in this case
        // or source. Selection is confined to the current account page.
        if !self
            .accounts
            .page
            .as_ref()?
            .items
            .iter()
            .any(|item| item.id == account_id)
        {
            return None;
        }
        self.reset_selection();
        self.selected_id = Some(account_id.to_owned());
        self.request_detail()
    }

    pub fn select_tab(&mut self, tab: AccountTab) -> Option<OsAccountsRequest> {
        if self.tab != tab {
            self.clear_credential_reveal();
        }
        self.tab = tab;
        if self.details.is_none() {
            return None;
        }
        match tab {
            AccountTab::Overview => None,
            AccountTab::Attributes
                if self.attributes.page.is_none() && self.attributes.pending.is_none() =>
            {
                self.request_attributes()
            }
            AccountTab::Associations
                if self.associations.page.is_none() && self.associations.pending.is_none() =>
            {
                self.request_associations()
            }
            AccountTab::Credentials
                if self.credentials.page.is_none() && self.credentials.pending.is_none() =>
            {
                self.request_credentials()
            }
            _ => None,
        }
    }

    pub fn select_credential(&mut self, credential_id: &str) -> bool {
        if self.selected_credential_id.as_deref() == Some(credential_id) {
            return false;
        }
        let present = self.credentials.page.as_ref().is_some_and(|page| {
            page.items
                .iter()
                .any(|credential| credential.id == credential_id)
        });
        if !present {
            return false;
        }
        if self.selected_credential_id.as_deref() != Some(credential_id) {
            self.selected_credential_id = Some(credential_id.to_owned());
            self.clear_credential_reveal();
        }
        true
    }

    fn clear_credential_reveal(&mut self) {
        self.credential_reveal_pending = None;
        self.credential_reveal_field = None;
        self.credential_copy_on_reveal = false;
        self.revealed_credential = None;
        self.pending_clipboard = None;
        self.last_copied_field = None;
        self.credential_reveal_error = None;
    }

    pub(crate) fn take_pending_clipboard(&mut self) -> Option<String> {
        self.pending_clipboard.take()
    }

    fn recently_copied_field(&self, field_name: &str, ctx: &egui::Context) -> bool {
        let Some((name, at)) = &self.last_copied_field else {
            return false;
        };
        if name != field_name {
            return false;
        }
        let ttl = std::time::Duration::from_millis(1200);
        let elapsed = at.elapsed();
        if elapsed < ttl {
            ctx.request_repaint_after(ttl - elapsed);
            true
        } else {
            false
        }
    }

    fn selected_credential_revealed(&self) -> bool {
        let Some(field_name) = self.credential_reveal_field.as_deref() else {
            return false;
        };
        self.revealed_credential.as_ref().is_some_and(|credential| {
            Some(credential.id.as_str()) == self.selected_credential_id.as_deref()
                && Some(credential.account_id.as_str()) == self.selected_id.as_deref()
                && credential.secrets.len() == 1
                && credential.secrets[0].name == field_name
        })
    }

    pub fn next_page(&mut self, tab: Option<AccountTab>) -> Option<OsAccountsRequest> {
        match tab {
            None => {
                if self.accounts.pending.is_some() {
                    return None;
                }
                let cursor = self.accounts.page.as_ref()?.next_cursor.clone()?;
                self.accounts.cursor = Some(cursor);
                self.accounts.page = None;
                self.reset_selection();
                self.request_accounts()
            }
            Some(AccountTab::Attributes) => {
                if self.attributes.pending.is_some() {
                    return None;
                }
                self.attributes.cursor = Some(self.attributes.page.as_ref()?.next_cursor.clone()?);
                self.attributes.page = None;
                self.request_attributes()
            }
            Some(AccountTab::Associations) => {
                if self.associations.pending.is_some() {
                    return None;
                }
                self.associations.cursor =
                    Some(self.associations.page.as_ref()?.next_cursor.clone()?);
                self.associations.page = None;
                self.request_associations()
            }
            Some(AccountTab::Credentials) => {
                if self.credentials.pending.is_some() {
                    return None;
                }
                self.credentials.cursor =
                    Some(self.credentials.page.as_ref()?.next_cursor.clone()?);
                self.credentials.page = None;
                self.selected_credential_id = None;
                self.clear_credential_reveal();
                self.request_credentials()
            }
            Some(AccountTab::Overview) => None,
        }
    }

    pub fn previous_page(&mut self, tab: Option<AccountTab>) -> Option<OsAccountsRequest> {
        match tab {
            None => {
                if self.accounts.pending.is_some() {
                    return None;
                }
                let cursor = self.accounts.page.as_ref()?.previous_cursor.clone()?;
                self.accounts.cursor = Some(cursor);
                self.accounts.page = None;
                self.reset_selection();
                self.request_accounts()
            }
            Some(AccountTab::Attributes) => {
                if self.attributes.pending.is_some() {
                    return None;
                }
                self.attributes.cursor =
                    Some(self.attributes.page.as_ref()?.previous_cursor.clone()?);
                self.attributes.page = None;
                self.request_attributes()
            }
            Some(AccountTab::Associations) => {
                if self.associations.pending.is_some() {
                    return None;
                }
                self.associations.cursor =
                    Some(self.associations.page.as_ref()?.previous_cursor.clone()?);
                self.associations.page = None;
                self.request_associations()
            }
            Some(AccountTab::Credentials) => {
                if self.credentials.pending.is_some() {
                    return None;
                }
                self.credentials.cursor =
                    Some(self.credentials.page.as_ref()?.previous_cursor.clone()?);
                self.credentials.page = None;
                self.selected_credential_id = None;
                self.clear_credential_reveal();
                self.request_credentials()
            }
            Some(AccountTab::Overview) => None,
        }
    }

    pub fn retry(&mut self, tab: Option<AccountTab>) -> Option<OsAccountsRequest> {
        match tab {
            None => self.request_accounts(),
            Some(AccountTab::Overview) => self.request_detail(),
            Some(AccountTab::Attributes) => self.request_attributes(),
            Some(AccountTab::Associations) => self.request_associations(),
            Some(AccountTab::Credentials) => self.request_credentials(),
        }
    }

    /// Ignore a result unless its *entire* request matches the matching slot.
    /// The response variant must also agree with the operation. Errors are
    /// visible and retryable; wrong-variant events cannot consume a pending slot.
    /// Any returned detail/child request must be queued on the worker.
    pub fn apply_reply(
        &mut self,
        request: &OsAccountsRequest,
        result: Result<OsAccountsResponse, String>,
    ) -> Vec<OsAccountsRequest> {
        if self
            .scope
            .as_ref()
            .is_none_or(|(case, source)| case != &request.case_id || source != &request.source_id)
            || request.generation > self.generation
        {
            return vec![];
        }
        let slot = match request.operation {
            AccountOperation::Search(_) => &self.accounts.pending,
            AccountOperation::Detail { .. } => &self.detail_pending,
            AccountOperation::Attributes(_) => &self.attributes.pending,
            AccountOperation::Associations(_) => &self.associations.pending,
            AccountOperation::Credentials(_) => &self.credentials.pending,
            AccountOperation::RevealCredential { .. } => &self.credential_reveal_pending,
        };
        if slot.as_ref() != Some(request) {
            return vec![];
        }
        match (&request.operation, &result) {
            (AccountOperation::Search(_), Ok(OsAccountsResponse::Accounts(_)))
            | (AccountOperation::Detail { .. }, Ok(OsAccountsResponse::Detail(_)))
            | (AccountOperation::Attributes(_), Ok(OsAccountsResponse::Attributes(_)))
            | (AccountOperation::Associations(_), Ok(OsAccountsResponse::Associations(_)))
            | (AccountOperation::Credentials(_), Ok(OsAccountsResponse::Credentials(_)))
            | (
                AccountOperation::RevealCredential { .. },
                Ok(OsAccountsResponse::RevealedCredential(_)),
            )
            | (_, Err(_)) => {}
            _ => return vec![],
        }
        match result {
            Ok(OsAccountsResponse::Accounts(page)) => {
                self.accounts.pending = None;
                if page.items.len() > usize::from(self.query.limit) {
                    self.accounts.error = Some("Account page exceeded the requested bound.".into());
                    return vec![];
                }
                self.accounts.error = None;
                let refresh_selection = std::mem::take(&mut self.refreshing_selection);
                let chosen = self
                    .selected_id
                    .as_ref()
                    .filter(|selected| page.items.iter().any(|item| &item.id == *selected))
                    .cloned()
                    .or_else(|| page.items.first().map(|item| item.id.clone()));
                self.accounts.page = Some(page);
                if let Some(id) = chosen {
                    if refresh_selection && self.selected_id.as_deref() == Some(id.as_str()) {
                        // A refreshed row may have changed while its ID stayed
                        // constant. Recheck its detail and child pages instead
                        // of leaving stale provenance under a current list.
                        self.request_detail().into_iter().collect()
                    } else {
                        self.select_account(&id).into_iter().collect()
                    }
                } else {
                    self.reset_selection();
                    vec![]
                }
            }
            Ok(OsAccountsResponse::Detail(details)) => {
                self.detail_pending = None;
                if let Some(ref value) = details {
                    if Some(value.summary.id.as_str()) != self.selected_id.as_deref() {
                        self.detail_error =
                            Some("Account detail identity did not match the request.".into());
                        return vec![];
                    }
                }
                self.detail_error = if details.is_none() {
                    Some("This account is no longer available in this source.".into())
                } else {
                    None
                };
                let same_account = details.is_some()
                    && self.details.as_ref().map(|d| d.summary.id.as_str())
                        == details.as_ref().map(|d| d.summary.id.as_str());
                self.details = details;
                self.attributes = PageState::default();
                self.associations = PageState::default();
                self.credentials = PageState::default();
                if !same_account {
                    self.selected_credential_id = None;
                    self.clear_credential_reveal();
                }
                self.select_tab(self.tab).into_iter().collect()
            }
            Ok(OsAccountsResponse::Attributes(page)) => {
                self.attributes.pending = None;
                if page.items.len() > usize::from(self.query.limit) {
                    self.attributes.error =
                        Some("Attribute page exceeded the requested bound.".into());
                } else {
                    self.attributes.error = None;
                    self.attributes.page = Some(page);
                }
                vec![]
            }
            Ok(OsAccountsResponse::Associations(page)) => {
                self.associations.pending = None;
                if page.items.len() > usize::from(self.query.limit) {
                    self.associations.error =
                        Some("Association page exceeded the requested bound.".into());
                } else {
                    self.associations.error = None;
                    self.associations.page = Some(page);
                }
                vec![]
            }
            Ok(OsAccountsResponse::Credentials(page)) => {
                self.credentials.pending = None;
                if page.items.len() > usize::from(self.query.limit) {
                    self.clear_credential_reveal();
                    self.credentials.error =
                        Some("Credential page exceeded the requested bound.".into());
                    self.selected_credential_id = None;
                } else {
                    self.credentials.error = None;
                    let prior_selected = self.selected_credential_id.clone();
                    self.selected_credential_id = self
                        .selected_credential_id
                        .as_ref()
                        .filter(|selected| page.items.iter().any(|item| &item.id == *selected))
                        .cloned()
                        .or_else(|| page.items.first().map(|item| item.id.clone()));
                    if self.selected_credential_id != prior_selected
                        || self.revealed_credential.as_ref().is_some_and(|revealed| {
                            Some(revealed.id.as_str()) != self.selected_credential_id.as_deref()
                                || Some(revealed.account_id.as_str()) != self.selected_id.as_deref()
                        })
                    {
                        self.clear_credential_reveal();
                    }
                    self.credentials.page = Some(page);
                }
                vec![]
            }
            Ok(OsAccountsResponse::RevealedCredential(credential)) => {
                self.credential_reveal_pending = None;
                let copy_only = std::mem::take(&mut self.credential_copy_on_reveal);
                if !copy_only {
                    self.revealed_credential = None;
                }
                let requested_field = self.credential_reveal_field.take();
                let AccountOperation::RevealCredential {
                    account_id,
                    credential_id,
                } = &request.operation
                else {
                    unreachable!("response variant was checked above")
                };
                let Some(mut credential) = credential else {
                    self.credential_reveal_error =
                        Some("This credential is no longer available in this source.".into());
                    return vec![];
                };
                let summary = self.credentials.page.as_ref().and_then(|page| {
                    page.items.iter().find(|summary| {
                        summary.id == credential.id
                            && summary.account_id == credential.account_id
                            && summary.data_source.id == credential.data_source.id
                    })
                });
                if credential.id != *credential_id
                    || credential.account_id != *account_id
                    || Some(account_id.as_str()) != self.selected_id.as_deref()
                    || Some(credential_id.as_str()) != self.selected_credential_id.as_deref()
                    || summary.is_none()
                {
                    self.credential_reveal_error =
                        Some("Credential reveal identity did not match the selected row.".into());
                    return vec![];
                }
                let Some(field_name) = requested_field else {
                    self.credential_reveal_error =
                        Some("Credential reveal was no longer requested.".into());
                    return vec![];
                };
                let descriptor = summary.and_then(|summary| {
                    summary
                        .secret_fields
                        .iter()
                        .find(|descriptor| descriptor.name == field_name)
                        .cloned()
                });
                let Some(descriptor) = descriptor else {
                    self.credential_reveal_error =
                        Some("The selected secret field is no longer available.".into());
                    return vec![];
                };
                // The existing exact-row API returns every secret in the row.
                // Retain only the eye-selected field in UI memory so rendering,
                // errors, and later state transitions cannot expose siblings.
                credential.secrets.retain(|secret| {
                    secret.name == descriptor.name && secret.kind == descriptor.kind
                });
                if credential.secrets.len() != 1 {
                    self.credential_reveal_error =
                        Some("The selected secret field could not be revealed exactly.".into());
                } else if copy_only {
                    self.credential_reveal_error = None;
                    self.pending_clipboard = Some(credential_secret_text(&credential.secrets[0], true));
                    self.last_copied_field = Some((field_name, std::time::Instant::now()));
                    // Restore field pointer if another field was already revealed on screen.
                    if let Some(existing) = self.revealed_credential.as_ref()
                        && let Some(secret) = existing.secrets.first()
                    {
                        self.credential_reveal_field = Some(secret.name.clone());
                    }
                } else {
                    self.credential_reveal_error = None;
                    self.credential_reveal_field = Some(field_name);
                    self.revealed_credential = Some(credential);
                }
                vec![]
            }
            Err(error) => {
                let message = if error.trim().is_empty() {
                    "Account data could not be loaded.".to_owned()
                } else {
                    error
                };
                match request.operation {
                    AccountOperation::Search(_) => {
                        self.accounts.pending = None;
                        self.accounts.error = Some(message);
                    }
                    AccountOperation::Detail { .. } => {
                        self.detail_pending = None;
                        self.detail_error = Some(message);
                        self.clear_credential_reveal();
                    }
                    AccountOperation::Attributes(_) => {
                        self.attributes.pending = None;
                        self.attributes.error = Some(message);
                    }
                    AccountOperation::Associations(_) => {
                        self.associations.pending = None;
                        self.associations.error = Some(message);
                    }
                    AccountOperation::Credentials(_) => {
                        self.credentials.pending = None;
                        self.credentials.error = Some(message);
                        self.clear_credential_reveal();
                    }
                    AccountOperation::RevealCredential { .. } => {
                        let copy_only = std::mem::take(&mut self.credential_copy_on_reveal);
                        self.credential_reveal_pending = None;
                        if copy_only {
                            self.credential_reveal_field = self
                                .revealed_credential
                                .as_ref()
                                .and_then(|c| c.secrets.first())
                                .map(|s| s.name.clone());
                        } else {
                            self.credential_reveal_field = None;
                            self.revealed_credential = None;
                        }
                        self.credential_reveal_error = Some(message);
                    }
                }
                vec![]
            }
        }
    }

    fn reset_pages(&mut self) {
        self.accounts = PageState::default();
        self.reset_selection();
    }

    fn reset_selection(&mut self) {
        self.refreshing_selection = false;
        self.compact_details = false;
        self.selected_id = None;
        self.tab = AccountTab::Overview;
        self.details = None;
        self.detail_pending = None;
        self.detail_error = None;
        self.attributes = PageState::default();
        self.associations = PageState::default();
        self.credentials = PageState::default();
        self.selected_credential_id = None;
        self.clear_credential_reveal();
    }

    fn make_request(&mut self, operation: AccountOperation) -> Option<OsAccountsRequest> {
        let (case_id, source_id) = self.scope.as_ref()?;
        self.generation = self
            .generation
            .checked_add(1)
            .expect("request generation exhausted");
        Some(OsAccountsRequest {
            generation: self.generation,
            case_id: case_id.clone(),
            source_id: source_id.clone(),
            operation,
        })
    }

    fn request_accounts(&mut self) -> Option<OsAccountsRequest> {
        let mut query = self.query.clone();
        query.cursor = self.accounts.cursor.clone();
        let request = self.make_request(AccountOperation::Search(query))?;
        self.accounts.error = None;
        self.accounts.pending = Some(request.clone());
        Some(request)
    }

    fn request_detail(&mut self) -> Option<OsAccountsRequest> {
        let account_id = self.selected_id.clone()?;
        let request = self.make_request(AccountOperation::Detail { account_id })?;
        // Selecting a different account already cleared the previous detail.
        self.detail_error = None;
        self.detail_pending = Some(request.clone());
        Some(request)
    }

    fn request_attributes(&mut self) -> Option<OsAccountsRequest> {
        let account_id = self.selected_id.clone()?;
        let request = self.make_request(AccountOperation::Attributes(AttributeQuery {
            account_id,
            cursor: self.attributes.cursor.clone(),
            limit: self.query.limit,
        }))?;
        self.attributes.error = None;
        self.attributes.pending = Some(request.clone());
        Some(request)
    }

    fn request_associations(&mut self) -> Option<OsAccountsRequest> {
        let account_id = self.selected_id.clone()?;
        let request = self.make_request(AccountOperation::Associations(AssociationQuery {
            account_id,
            kind: None,
            cursor: self.associations.cursor.clone(),
            limit: self.query.limit,
        }))?;
        self.associations.error = None;
        self.associations.pending = Some(request.clone());
        Some(request)
    }

    fn request_credentials(&mut self) -> Option<OsAccountsRequest> {
        let account_id = self.selected_id.clone()?;
        let request = self.make_request(AccountOperation::Credentials(CredentialQuery {
            account_id,
            cursor: self.credentials.cursor.clone(),
            limit: self.query.limit,
        }))?;
        self.credentials.error = None;
        self.credentials.pending = Some(request.clone());
        Some(request)
    }

    /// Begin an explicit reveal for the selected row's first declared field.
    /// Kept as a narrow compatibility helper for non-UI callers and tests; the
    /// Credentials view uses `reveal_selected_credential_field` for each eye.
    pub fn reveal_selected_credential(&mut self) -> Option<OsAccountsRequest> {
        let credential_id = self.selected_credential_id.as_deref()?;
        let field_name = self
            .credentials
            .page
            .as_ref()?
            .items
            .iter()
            .find(|credential| credential.id == credential_id)?
            .secret_fields
            .first()?
            .name
            .clone();
        self.reveal_selected_credential_field(&field_name)
    }

    /// Begin the explicit selected-field reveal. The existing operation fetches
    /// one exact row, but the accepted response is immediately reduced to only
    /// this declared field before it is retained by the UI.
    pub fn reveal_selected_credential_field(
        &mut self,
        field_name: &str,
    ) -> Option<OsAccountsRequest> {
        if self.tab != AccountTab::Credentials || self.credential_reveal_pending.is_some() {
            return None;
        }
        let account_id = self.selected_id.clone()?;
        let credential_id = self.selected_credential_id.clone()?;
        let declared = self.credentials.page.as_ref().is_some_and(|page| {
            page.items.iter().any(|credential| {
                credential.id == credential_id
                    && credential.account_id == account_id
                    && credential
                        .secret_fields
                        .iter()
                        .any(|descriptor| descriptor.name == field_name)
            })
        });
        if !declared {
            self.clear_credential_reveal();
            return None;
        }
        self.clear_credential_reveal();
        self.credential_reveal_field = Some(field_name.to_owned());
        let Some(request) = self.make_request(AccountOperation::RevealCredential {
            account_id,
            credential_id,
        }) else {
            self.clear_credential_reveal();
            return None;
        };
        self.credential_reveal_pending = Some(request.clone());
        Some(request)
    }

    pub fn copy_selected_credential_field(
        &mut self,
        field_name: &str,
    ) -> Option<OsAccountsRequest> {
        if self.tab != AccountTab::Credentials || self.credential_reveal_pending.is_some() {
            return None;
        }
        let account_id = self.selected_id.clone()?;
        let credential_id = self.selected_credential_id.clone()?;
        let declared = self.credentials.page.as_ref().is_some_and(|page| {
            page.items.iter().any(|credential| {
                credential.id == credential_id
                    && credential.account_id == account_id
                    && credential
                        .secret_fields
                        .iter()
                        .any(|descriptor| descriptor.name == field_name)
            })
        });
        if !declared {
            return None;
        }
        self.credential_reveal_error = None;
        self.credential_copy_on_reveal = true;
        self.credential_reveal_field = Some(field_name.to_owned());
        let Some(request) = self.make_request(AccountOperation::RevealCredential {
            account_id,
            credential_id,
        }) else {
            self.credential_copy_on_reveal = false;
            return None;
        };
        self.credential_reveal_pending = Some(request.clone());
        Some(request)
    }

    /// Draw only native egui controls. Returns worker requests produced by
    /// search, pagination, selection, tab changes, or retry. This method never
    /// fetches data; the caller owns worker dispatch and event delivery.
    pub fn inspector(&mut self, ui: &mut egui::Ui) -> Vec<OsAccountsRequest> {
        let mut requests = vec![];
        let height = ui.available_height().max(150.);
        egui::ScrollArea::vertical()
            .id_salt(("account-inspector", &self.scope, &self.selected_id))
            .min_scrolled_height(20.)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.allocate_ui(egui::vec2(ui.available_width(), height), |ui| {
                    self.detail_ui(ui, &mut requests);
                });
            });
        requests
    }

    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        source_name: Option<&str>,
        docked: bool,
    ) -> Vec<OsAccountsRequest> {
        let mut requests = vec![];
        if !docked {
            let details_were_visible = self.compact_details;
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.compact_details, false, "Accounts");
                ui.add_enabled_ui(self.selected_id.is_some(), |ui| {
                    ui.selectable_value(&mut self.compact_details, true, "Details");
                });
                if let Some((case, source)) = &self.scope {
                    let label = format!(
                        "Source: {}",
                        source.as_deref().unwrap_or("all case sources")
                    );
                    ui.add(egui::Label::new(&label).truncate())
                        .on_hover_ui(|ui| {
                            ui.label(format!("Case: {case}\n{label}"));
                        });
                }
            });
            if details_were_visible && !self.compact_details {
                self.clear_credential_reveal();
            }
            // Keep the list/detail switch pinned. On short screens let the
            // heading and pager scroll rather than clipping the only row.
            let details = self.compact_details && self.selected_id.is_some();
            let height = ui.available_height().max(300.);
            let identity = details.then_some(&self.selected_id);
            egui::ScrollArea::vertical()
                .id_salt((
                    "compact-accounts",
                    &self.scope,
                    identity,
                    &self.query.search,
                ))
                .show(ui, |ui| {
                    ui.allocate_ui(egui::vec2(ui.available_width(), height), |ui| {
                        if details {
                            self.detail_ui(ui, &mut requests);
                        } else {
                            self.account_list(ui, &mut requests, true, source_name);
                        }
                    });
                });
        } else {
            self.account_list(ui, &mut requests, false, source_name);
        }
        requests
    }

    fn account_list(
        &mut self,
        ui: &mut egui::Ui,
        requests: &mut Vec<OsAccountsRequest>,
        compact: bool,
        source_name: Option<&str>,
    ) {
        let Some((case, source)) = self.scope.as_ref() else {
            ui.label("Select a case or data source to browse indexed OS identities.");
            return;
        };
        if !compact {
            ui.horizontal(|ui| {
                ui.heading("OS Accounts");
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(
                            source_name
                                .or(source.as_deref())
                                .unwrap_or("All case sources"),
                        )
                        .weak(),
                    )
                    .truncate(),
                )
                .on_hover_ui(|ui| {
                    ui.label(format!(
                        "Case: {case}\nSource: {}",
                        source.as_deref().unwrap_or("all")
                    ));
                });
            });
        }
        ui.horizontal_wrapped(|ui| {
            if !compact {
                ui.label("Search accounts");
            }
            let input = ui
                .add(
                    egui::TextEdit::singleline(&mut self.draft)
                        .desired_width((ui.available_width() - 133.).clamp(90., 280.))
                        .hint_text("Login, SID, UID, realm, host…"),
                )
                .on_hover_ui(|ui| {
                    ui.label(format!(
                        "Search is limited to {MAX_SEARCH_BYTES} UTF-8 bytes; pages contain at most {MAX_PAGE_LIMIT} accounts."
                    ));
                });
            let submit = ui.button("Search").clicked()
                || (input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
            if submit {
                match self.set_search(
                    &self.draft.clone(),
                    self.query.realm_id.clone(),
                    self.query.host_id.clone(),
                ) {
                    Ok(next) => requests.extend(next),
                    Err(error) => self.input_error = Some(error.to_string()),
                }
            }
            if ui
                .add_enabled(!self.query.search.is_empty(), egui::Button::new("Clear"))
                .clicked()
            {
                if let Ok(next) =
                    self.set_search("", self.query.realm_id.clone(), self.query.host_id.clone())
                {
                    requests.extend(next);
                }
            }
        });
        if let Some(error) = &self.input_error {
            ui.colored_label(ERROR, error);
        }
        if !compact {
            ui.separator();
        }
        let mut chosen = None;
        let mut page_action = None;
        let mut retry_accounts = false;
        use egui_extras::{Column, TableBuilder};
        if !compact {
            ui.strong("Indexed identities");
        }
        page_state(ui, "accounts", &self.accounts);
        if self.accounts.error.is_some() && ui.button("Retry accounts").clicked() {
            retry_accounts = true;
        }
        if let Some(page) = &self.accounts.page {
            if page.items.is_empty() && self.accounts.error.is_none() {
                ui.weak(if self.query.search.is_empty() {
                    "No operating-system accounts were indexed."
                } else {
                    "No matching accounts."
                });
            } else {
                let width = ui.available_width().max(535.);
                // Reserve the table header and pager in the upper pane.
                let height = ui.available_height() - 76.;
                let mut reveal = None;
                if self.accounts.pending.is_none()
                    && !ui.ctx().egui_wants_keyboard_input()
                    && !egui::Popup::is_any_open(ui.ctx())
                    && let Some(index) = page
                        .items
                        .iter()
                        .position(|a| Some(&a.id) == self.selected_id.as_ref())
                {
                    let next = ui.input_mut(|i| {
                        if i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp) {
                            index.saturating_sub(1)
                        } else if i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown) {
                            (index + 1).min(page.items.len() - 1)
                        } else {
                            index
                        }
                    });
                    if next != index {
                        reveal = Some(next);
                        chosen = Some(page.items[next].id.clone());
                    }
                }
                egui::ScrollArea::horizontal()
                    .id_salt("account-table-width")
                    .show(ui, |ui| {
                        ui.set_width(width);
                        let mut table = TableBuilder::new(ui)
                            .id_salt((
                                "account-identities",
                                &self.scope,
                                &self.query.search,
                                &self.accounts.cursor,
                            ))
                            .striped(true)
                            .resizable(true)
                            .sense(egui::Sense::click())
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            .min_scrolled_height(26.)
                            .max_scroll_height(height.max(26.))
                            .auto_shrink([false, compact]);
                        if let Some(index) = reveal {
                            table = table.scroll_to_row(index, None);
                        }
                        for fraction in [0.22, 0.30, 0.17, 0.11] {
                            table = table
                                .column(Column::initial(width * fraction).at_least(52.).clip(true));
                        }
                        table
                            .column(Column::remainder().at_least(64.).clip(true))
                            .header(24., |mut header| {
                                for label in ["Login", "Realm", "Status", "Files", "Artifacts"] {
                                    header.col(|ui| {
                                        ui.strong(label);
                                    });
                                }
                            })
                            .body(|body| {
                                body.rows(24., page.items.len(), |mut row| {
                                    let account = &page.items[row.index()];
                                    row.set_selected(
                                        self.selected_id.as_ref() == Some(&account.id),
                                    );
                                    let login = account
                                        .login_name
                                        .as_deref()
                                        .unwrap_or_else(|| account.display_name());
                                    let realm = realm_name(account);
                                    let status = account_status_label(account.status);
                                    let mut file_buf = [0u8; 20];
                                    let file_count =
                                        format_u64(account.file_count, &mut file_buf);
                                    let mut art_buf = [0u8; 20];
                                    let artifact_count =
                                        format_u64(account.artifact_count, &mut art_buf);
                                    for value in [login, realm, status, file_count, artifact_count]
                                    {
                                        row.col(|ui| {
                                            ui.add(
                                                egui::Label::new(value)
                                                    .selectable(false)
                                                    .truncate(),
                                            )
                                            .on_hover_ui(|ui| {
                                                ui.label(value);
                                            });
                                        });
                                    }
                                    if row.response().clicked() {
                                        chosen = Some(account.id.clone());
                                    }
                                })
                            });
                    });
            }
        }
        pager(ui, &self.accounts, &mut page_action);
        if let Some(id) = chosen {
            if let Some(request) = self.select_account(&id) {
                requests.push(request);
            }
            self.compact_details = compact;
        }
        if retry_accounts {
            if let Some(request) = self.retry(None) {
                requests.push(request);
            }
        }
        if let Some(forward) = page_action {
            if let Some(request) = if forward {
                self.next_page(None)
            } else {
                self.previous_page(None)
            } {
                requests.push(request);
            }
        }
    }

    fn detail_ui(&mut self, ui: &mut egui::Ui, requests: &mut Vec<OsAccountsRequest>) {
        let Some(id) = &self.selected_id else {
            ui.label("Select an account to inspect its evidence.");
            return;
        };
        if let Some(details) = &self.details {
            ui.heading(details.summary.display_name());
        }
        ui.weak(format!("Account ID · {id}"));
        if self.detail_pending.is_some() && self.details.is_none() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Loading account details…");
            });
        }
        if let Some(error) = &self.detail_error {
            ui.colored_label(ERROR, format!("Account unavailable: {error}"));
            if ui.button("Retry account").clicked() {
                if let Some(request) = self.retry(Some(AccountTab::Overview)) {
                    requests.push(request);
                }
            }
        }
        let Some(details) = &self.details else {
            return;
        };
        let summary = &details.summary;
        let associated = summary.file_count.saturating_add(summary.artifact_count);
        ui.label(format!(
            "{:?} · {:?} · {}",
            summary.account_type,
            summary.status,
            super::count_label(associated, "associated object")
        ));
        let mut new_tab = None;
        ui.horizontal_wrapped(|ui| {
            for (tab, label) in [
                (AccountTab::Overview, "Overview".to_owned()),
                (
                    AccountTab::Attributes,
                    format!("Attributes ({})", summary.attribute_count),
                ),
                (
                    AccountTab::Associations,
                    format!("Associations ({associated})"),
                ),
                (AccountTab::Credentials, "Credentials".to_owned()),
            ] {
                if ui.selectable_label(self.tab == tab, label).clicked() {
                    new_tab = Some(tab);
                }
            }
        });
        if let Some(tab) = new_tab {
            if let Some(request) = self.select_tab(tab) {
                requests.push(request);
            }
        }
        let details = self.details.as_ref().expect("detail was displayed above");
        ui.separator();
        match self.tab {
            AccountTab::Overview => {
                ui.push_id(&self.selected_id, |ui| overview(ui, details));
            }
            AccountTab::Attributes => {
                let mut action = None;
                page_state(ui, "attributes", &self.attributes);
                egui::ScrollArea::vertical()
                    .id_salt(("account-attributes", &self.selected_id))
                    .min_scrolled_height(20.)
                    .max_height((ui.available_height() - 48.).max(30.))
                    .show(ui, |ui| {
                        if let Some(page) = &self.attributes.page {
                            if page.items.is_empty() && self.attributes.error.is_none() {
                                ui.label(
                                    "No host- or realm-scoped extended properties were returned.",
                                );
                            }
                            for attribute in &page.items {
                                attribute_ui(ui, attribute);
                            }
                        }
                    });
                pager(ui, &self.attributes, &mut action);
                if let Some(forward) = action {
                    if let Some(request) = if forward {
                        self.next_page(Some(AccountTab::Attributes))
                    } else {
                        self.previous_page(Some(AccountTab::Attributes))
                    } {
                        requests.push(request);
                    }
                }
                if self.attributes.error.is_some() && ui.button("Retry attributes").clicked() {
                    if let Some(request) = self.retry(Some(AccountTab::Attributes)) {
                        requests.push(request);
                    }
                }
            }
            AccountTab::Associations => {
                let mut action = None;
                page_state(ui, "associations", &self.associations);
                egui::ScrollArea::vertical()
                    .id_salt(("account-associations", &self.selected_id))
                    .min_scrolled_height(20.)
                    .max_height((ui.available_height() - 48.).max(30.))
                    .show(ui, |ui| {
                        if let Some(page) = &self.associations.page {
                            if page.items.is_empty() && self.associations.error.is_none() {
                                ui.label("No files or artifacts are linked to this account.");
                            }
                            for association in &page.items {
                                association_ui(ui, association);
                            }
                        }
                    });
                pager(ui, &self.associations, &mut action);
                if let Some(forward) = action {
                    if let Some(request) = if forward {
                        self.next_page(Some(AccountTab::Associations))
                    } else {
                        self.previous_page(Some(AccountTab::Associations))
                    } {
                        requests.push(request);
                    }
                }
                if self.associations.error.is_some() && ui.button("Retry associations").clicked() {
                    if let Some(request) = self.retry(Some(AccountTab::Associations)) {
                        requests.push(request);
                    }
                }
            }
            AccountTab::Credentials => self.credentials_ui(ui, requests),
        }
    }

    fn credentials_ui(&mut self, ui: &mut egui::Ui, requests: &mut Vec<OsAccountsRequest>) {
        let mut page_action = None;
        let mut selected = None;
        let mut reveal_action = None;
        let mut copied_now: Option<String> = None;
        page_state(ui, "credentials", &self.credentials);
        if let Some(page) = &self.credentials.page {
            if page.items.is_empty() && self.credentials.error.is_none() {
                ui.label("No recovered credentials are linked to this account.");
            } else {
                ui.weak("Credential lists never load secret values. Each eye fetches one exact row and displays only that field.");
                let list_height = if ui.available_height() < 280. {
                    76.
                } else {
                    116.
                };
                let row_height = ui.spacing().interact_size.y.max(
                    ui.text_style_height(&egui::TextStyle::Button)
                        + ui.spacing().button_padding.y * 2.0,
                );
                egui::ScrollArea::vertical()
                    .id_salt((
                        "account-credentials-list",
                        &self.selected_id,
                        &self.credentials.cursor,
                    ))
                    .max_height(list_height)
                    .show_rows(ui, row_height, page.items.len(), |ui, range| {
                        for credential in &page.items[range] {
                            let label = credential_summary_label(credential);
                            let response = ui
                                .add(
                                    egui::Button::selectable(
                                        self.selected_credential_id.as_ref()
                                            == Some(&credential.id),
                                        label,
                                    )
                                    .min_size(egui::vec2(0.0, row_height))
                                    .truncate(),
                                )
                                .on_hover_ui(|ui| {
                                    ui.label(format!(
                                        "{} · {}",
                                        credential.data_source.name, credential.sensitivity
                                    ));
                                });
                            if response.clicked() {
                                selected = Some(credential.id.clone());
                            }
                        }
                    });
                ui.separator();
                let credential = self
                    .selected_credential_id
                    .as_ref()
                    .and_then(|id| page.items.iter().find(|credential| &credential.id == id));
                if let Some(credential) = credential {
                    let revealed = self.revealed_credential.as_ref().filter(|revealed| {
                        revealed.id == credential.id
                            && revealed.account_id == credential.account_id
                            && revealed.data_source.id == credential.data_source.id
                    });
                    let selected_field = self.credential_reveal_field.as_deref();
                    let reveal_pending = self.credential_reveal_pending.is_some();
                    egui::ScrollArea::vertical()
                        .id_salt(("account-credential-detail", &credential.id))
                        .min_scrolled_height(24.)
                        .max_height((ui.available_height() - 48.).max(40.))
                        .show(ui, |ui| {
                            ui.strong(&credential.credential_kind);
                            field(
                                ui,
                                "Username",
                                credential.username.as_deref().unwrap_or("Not recorded"),
                            );
                            field(ui, "SID", credential.sid.as_deref().unwrap_or("Not recorded"));
                            field(ui, "Sensitivity", &credential.sensitivity);
                            field(ui, "Data source", &credential.data_source.name);
                            field(
                                ui,
                                "Observed",
                                credential
                                    .observed_at
                                    .map(|value| format!("{value} (epoch seconds)"))
                                    .unwrap_or_else(|| "Not recorded".into()),
                            );
                            field(ui, "Credential ID", &credential.id);
                            if !credential.metadata.is_empty() {
                                ui.separator();
                                ui.strong("Non-secret metadata");
                                for (name, value) in &credential.metadata {
                                    field(ui, name, json_value_text(value));
                                }
                            }
                            ui.separator();
                            ui.strong(format!(
                                "Sensitive fields ({})",
                                credential.secret_fields.len()
                            ));
                            if let Some(error) = &self.credential_reveal_error {
                                ui.colored_label(ERROR, format!("Reveal unavailable: {error}"));
                            }
                            if credential.secret_fields.is_empty() {
                                ui.label("No secret value was emitted for this credential.");
                            } else {
                                let visible = revealed.is_some_and(|revealed| {
                                    selected_field.is_some_and(|field_name| {
                                        revealed.secrets.iter().any(|secret| {
                                            secret.name == field_name
                                        })
                                    })
                                });
                                if visible {
                                    ui.colored_label(WARNING, "One sensitive value is visible.");
                                } else {
                                    ui.weak("Values are masked. Use the eye to reveal or copy icon to copy a field.");
                                }
                                for descriptor in &credential.secret_fields {
                                    let field_is_selected =
                                        selected_field == Some(descriptor.name.as_str());
                                    let exact = field_is_selected
                                        .then(|| {
                                            revealed.and_then(|revealed| {
                                                revealed.secrets.iter().find(|secret| {
                                                    secret.name == descriptor.name
                                                        && secret.kind == descriptor.kind
                                                })
                                            })
                                        })
                                        .flatten();
                                    let recently_copied =
                                        self.recently_copied_field(&descriptor.name, ui.ctx());
                                    match credential_secret_field_ui(
                                        ui,
                                        descriptor,
                                        exact,
                                        reveal_pending && field_is_selected,
                                        !reveal_pending,
                                        recently_copied,
                                    ) {
                                        Some(CredentialFieldClick::ToggleReveal) => {
                                            reveal_action = Some(if exact.is_some() {
                                                CredentialRevealAction::Hide
                                            } else {
                                                CredentialRevealAction::Reveal(
                                                    descriptor.name.clone(),
                                                )
                                            });
                                        }
                                        Some(CredentialFieldClick::Copy) => {
                                            if let Some(secret) = exact {
                                                ui.ctx().copy_text(credential_secret_text(secret, true));
                                                copied_now = Some(descriptor.name.clone());
                                            } else {
                                                reveal_action = Some(CredentialRevealAction::Copy(
                                                    descriptor.name.clone(),
                                                ));
                                            }
                                        }
                                        None => {}
                                    }
                                }
                            }
                            ui.separator();
                            provenance_ui(ui, &credential.provenance);
                        });
                }
            }
        }
        pager(ui, &self.credentials, &mut page_action);
        if self.credentials.error.is_some() && ui.button("Retry credentials").clicked() {
            if let Some(request) = self.retry(Some(AccountTab::Credentials)) {
                requests.push(request);
            }
        }
        if let Some(name) = copied_now {
            self.last_copied_field = Some((name, std::time::Instant::now()));
        }
        // Apply reveal/hide first so a simultaneous row change wins and clears
        // transient values rather than exposing them under another summary.
        if let Some(action) = reveal_action {
            match action {
                CredentialRevealAction::Reveal(field_name) => {
                    if let Some(request) = self.reveal_selected_credential_field(&field_name) {
                        requests.push(request);
                    }
                }
                CredentialRevealAction::Copy(field_name) => {
                    if let Some(request) = self.copy_selected_credential_field(&field_name) {
                        requests.push(request);
                    }
                }
                CredentialRevealAction::Hide => self.clear_credential_reveal(),
            }
        }
        if let Some(id) = selected {
            self.select_credential(&id);
        }
        if let Some(forward) = page_action {
            if let Some(request) = if forward {
                self.next_page(Some(AccountTab::Credentials))
            } else {
                self.previous_page(Some(AccountTab::Credentials))
            } {
                requests.push(request);
            }
        }
    }
}

fn page_state<T>(ui: &mut egui::Ui, label: &str, state: &PageState<T>) {
    if state.pending.is_some() && state.page.is_none() {
        ui.spinner();
        ui.label(format!("Loading {label}…"));
    }
    if let Some(error) = &state.error {
        ui.colored_label(
            if state.page.is_some() { WARNING } else { ERROR },
            format!("{label} unavailable: {error}"),
        );
    }
}

fn pager<T>(ui: &mut egui::Ui, state: &PageState<T>, action: &mut Option<bool>) {
    let Some(page) = &state.page else {
        return;
    };
    ui.horizontal_wrapped(|ui| {
        ui.label(match page.total {
            Some(total) => format!("{} of {total} on this page", page.items.len()),
            None => format!("{} on this page", page.items.len()),
        });
        if let Some(as_of) = &page.as_of {
            ui.weak(format!("As of {as_of}"));
        }
        if ui
            .add_enabled(
                state.pending.is_none() && page.previous_cursor.is_some(),
                egui::Button::new("Previous"),
            )
            .clicked()
        {
            *action = Some(false);
        }
        if ui
            .add_enabled(
                state.pending.is_none() && page.next_cursor.is_some(),
                egui::Button::new("Next"),
            )
            .clicked()
        {
            *action = Some(true);
        }
    });
}

fn realm_name(account: &AccountSummary) -> &str {
    account
        .realm
        .names
        .iter()
        .find(|name| !name.trim().is_empty())
        .map(String::as_str)
        .or(account.realm.address.as_deref())
        .unwrap_or("Unknown realm")
}

fn account_status_label(status: martyrdom_accounts::AccountStatus) -> &'static str {
    use martyrdom_accounts::AccountStatus;
    match status {
        AccountStatus::Active => "Active",
        AccountStatus::Disabled => "Disabled",
        AccountStatus::Locked => "Locked",
        AccountStatus::Expired => "Expired",
        AccountStatus::Deleted => "Deleted",
        AccountStatus::Merged => "Merged",
        AccountStatus::Unknown => "Unknown",
    }
}

fn format_u64(mut n: u64, buf: &mut [u8; 20]) -> &str {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    std::str::from_utf8(&buf[i..]).unwrap()
}

fn field(ui: &mut egui::Ui, label: &str, value: impl std::fmt::Display) {
    let value = value.to_string();
    if value.is_empty() || value == "Not recorded" {
        return;
    }
    let label_width = (ui.available_width() * 0.36).min(148.);
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            egui::vec2(label_width, 0.),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_width(label_width);
                ui.add(egui::Label::new(egui::RichText::new(label).weak()).wrap());
            },
        );
        ui.add(egui::Label::new(value).selectable(true).wrap());
    });
}

fn overview(ui: &mut egui::Ui, details: &AccountDetails) {
    egui::ScrollArea::vertical()
        .id_salt("account-overview")
        .min_scrolled_height(20.)
        .max_height(ui.available_height().max(30.))
        .show(ui, |ui| {
            let summary = &details.summary;
            ui.strong("Basic properties");
            field(
                ui,
                "Login",
                summary.login_name.as_deref().unwrap_or("Not recorded"),
            );
            field(
                ui,
                "Full name",
                summary.full_name.as_deref().unwrap_or("Not recorded"),
            );
            field(
                ui,
                "Created",
                details
                    .created_at
                    .map(|value| {
                        chrono::DateTime::from_timestamp(value, 0)
                            .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                            .unwrap_or_else(|| format!("{value} (epoch seconds)"))
                    })
                    .unwrap_or_else(|| "Not recorded".into()),
            );
            field(
                ui,
                "Object ID",
                summary
                    .object_id
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "Not recorded".into()),
            );
            ui.separator();
            ui.strong(format!("Identifiers ({})", details.identifiers.len()));
            if details.identifiers.is_empty() {
                ui.label("No identifiers were recorded.");
            }
            for identifier in &details.identifiers {
                field(
                    ui,
                    &format!(
                        "{:?}{}",
                        identifier.kind,
                        if identifier.primary {
                            " · primary"
                        } else {
                            ""
                        }
                    ),
                    &identifier.value,
                );
            }
            ui.separator();
            ui.strong("Realm");
            field(
                ui,
                "Names",
                if summary.realm.names.is_empty() {
                    "Unknown".into()
                } else {
                    summary.realm.names.join(", ")
                },
            );
            field(
                ui,
                "Address",
                summary.realm.address.as_deref().unwrap_or("Not recorded"),
            );
            field(
                ui,
                "Scope",
                format!(
                    "{:?} · {:?}",
                    summary.realm.scope, summary.realm.scope_confidence
                ),
            );
            field(
                ui,
                "Scope host",
                summary
                    .realm
                    .scope_host
                    .as_ref()
                    .map(|host| host.name.as_str())
                    .unwrap_or("Not host-scoped"),
            );
            field(ui, "Realm ID", &summary.realm.id);
            ui.separator();
            const MAX_OVERVIEW_ITEMS: usize = 50;
            ui.strong(format!(
                "Host and data-source instances ({})",
                details.instances.len()
            ));
            if details.instances.is_empty() {
                ui.label("No host-specific instances were recorded.");
            }
            for (index, instance) in details.instances.iter().take(MAX_OVERVIEW_ITEMS).enumerate() {
                egui::CollapsingHeader::new(format!(
                    "{} · {} · {:?}",
                    instance.host.name, instance.data_source.name, instance.instance_type
                ))
                .id_salt(("account-instance", &instance.id, index))
                .show(ui, |ui| {
                    field(ui, "Host ID", &instance.host.id);
                    field(ui, "Data source ID", &instance.data_source.id);
                    provenance_ui(ui, &instance.provenance);
                });
            }
            if details.instances.len() > MAX_OVERVIEW_ITEMS {
                ui.weak(format!(
                    "Showing first {MAX_OVERVIEW_ITEMS} of {} instances.",
                    details.instances.len()
                ));
            }
            ui.separator();
            ui.strong(format!("Account provenance ({})", details.provenance.len()));
            for (index, provenance) in details.provenance.iter().take(MAX_OVERVIEW_ITEMS).enumerate() {
                egui::CollapsingHeader::new(format!(
                    "Source {} · {}",
                    index + 1,
                    provenance.source_name
                ))
                .id_salt(("account-provenance", index))
                .show(ui, |ui| provenance_fields(ui, provenance));
            }
            if details.provenance.len() > MAX_OVERVIEW_ITEMS {
                ui.weak(format!(
                    "Showing first {MAX_OVERVIEW_ITEMS} of {} provenance records.",
                    details.provenance.len()
                ));
            }
        });
}

fn attribute_ui(ui: &mut egui::Ui, attribute: &AccountAttribute) {
    ui.collapsing(
        format!("{} · {}", attribute.name, attribute_value(&attribute.value)),
        |ui| {
            field(ui, "Value type", value_kind(&attribute.value));
            field(
                ui,
                "Scope",
                attribute
                    .host
                    .as_ref()
                    .map(|host| host.name.as_str())
                    .unwrap_or("Realm / global"),
            );
            field(
                ui,
                "Data source",
                attribute
                    .data_source
                    .as_ref()
                    .map(|source| source.name.as_str())
                    .unwrap_or("Not source-scoped"),
            );
            field(ui, "Attribute ID", &attribute.id);
            provenance_ui(ui, &attribute.provenance);
        },
    );
}

fn association_ui(ui: &mut egui::Ui, association: &AssociatedObject) {
    ui.collapsing(
        format!("{} · {:?}", association.label, association.kind),
        |ui| {
            field(
                ui,
                "Kind",
                match association.kind {
                    AssociationKind::File => "File",
                    AssociationKind::Artifact => "Artifact",
                },
            );
            field(ui, "Object type", &association.object_type);
            field(
                ui,
                "Path",
                association.path.as_deref().unwrap_or("Not recorded"),
            );
            field(
                ui,
                "Host",
                association
                    .host
                    .as_ref()
                    .map(|host| host.name.as_str())
                    .unwrap_or("No host"),
            );
            field(ui, "Data source", &association.data_source.name);
            field(
                ui,
                "Observed",
                association
                    .observed_at
                    .map(|value| format!("{value} (epoch seconds)"))
                    .unwrap_or_else(|| "Not recorded".into()),
            );
            field(ui, "Object ID", &association.id);
            provenance_ui(ui, &association.provenance);
        },
    );
}

const MASKED_CREDENTIAL_VALUE: &str = "••••••••";

enum CredentialRevealAction {
    Reveal(String),
    Copy(String),
    Hide,
}

enum CredentialFieldClick {
    ToggleReveal,
    Copy,
}

fn credential_summary_label(credential: &AccountCredentialSummary) -> String {
    let identity = credential
        .username
        .as_deref()
        .or(credential.sid.as_deref())
        .unwrap_or("Account credential");
    let state =
        credential_safe_metadata(credential, &["state", "credential_state", "recovery_state"])
            .unwrap_or("Not recorded");
    let method = credential_safe_metadata(
        credential,
        &[
            "method",
            "credential_method",
            "recovery_method",
            "derivation_method",
        ],
    )
    .unwrap_or("Not recorded");
    format!(
        "Kind: {} · {identity} · State: {state} · Method: {method}",
        credential.credential_kind
    )
}

fn credential_safe_metadata<'a>(
    credential: &'a AccountCredentialSummary,
    names: &[&str],
) -> Option<&'a str> {
    names.iter().find_map(|name| {
        credential
            .metadata
            .get(*name)
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.trim().is_empty())
    })
}

fn json_value_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "Null".into(),
        serde_json::Value::String(value) => value.clone(),
        serde_json::Value::Bool(value) => if *value { "True" } else { "False" }.into(),
        serde_json::Value::Number(value) => value.to_string(),
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => value.to_string(),
    }
}

fn credential_secret_text(secret: &CredentialSecretField, revealed: bool) -> String {
    if revealed {
        json_value_text(secret.value.expose())
    } else {
        MASKED_CREDENTIAL_VALUE.into()
    }
}

fn credential_secret_eye_button(
    ui: &mut egui::Ui,
    field_name: &str,
    revealed: bool,
    enabled: bool,
) -> egui::Response {
    let action_word = if revealed { "Hide" } else { "Reveal" };
    let (rect, response) = ui.allocate_exact_size(egui::vec2(24., 20.), egui::Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::Role::Button,
            enabled,
            format!("{action_word} {field_name}"),
        )
    });
    let visuals = ui.style().interact_selectable(&response, revealed);
    if revealed || response.hovered() || response.has_focus() {
        ui.painter().rect(
            rect,
            4.,
            visuals.weak_bg_fill,
            visuals.bg_stroke,
            egui::StrokeKind::Inside,
        );
    }
    let color = if enabled {
        visuals.text_color()
    } else {
        ui.visuals().weak_text_color()
    };
    let center = rect.center();
    let stroke = egui::Stroke::new(1.4, color);
    ui.painter().add(egui::Shape::ellipse_stroke(
        center,
        egui::vec2(7., 4.5),
        stroke,
    ));
    ui.painter().circle_filled(center, 2.1, color);
    if !revealed {
        ui.painter().line_segment(
            [center + egui::vec2(-6., 6.), center + egui::vec2(6., -6.)],
            egui::Stroke::new(1.4, color),
        );
    }
    response.on_hover_ui(|ui| {
        ui.label(format!("{action_word} {field_name}"));
    })
}

fn credential_secret_copy_button(
    ui: &mut egui::Ui,
    field_name: &str,
    copied: bool,
    enabled: bool,
) -> egui::Response {
    let action_word = if copied { "Copied" } else { "Copy" };
    let (rect, response) = ui.allocate_exact_size(egui::vec2(24., 20.), egui::Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::Role::Button,
            enabled,
            format!("{action_word} {field_name}"),
        )
    });
    let visuals = ui.style().interact_selectable(&response, copied);
    if copied || response.hovered() || response.has_focus() {
        ui.painter().rect(
            rect,
            4.,
            visuals.weak_bg_fill,
            visuals.bg_stroke,
            egui::StrokeKind::Inside,
        );
    }
    let color = if !enabled {
        ui.visuals().weak_text_color()
    } else if copied {
        egui::Color32::from_rgb(114, 189, 145)
    } else {
        visuals.text_color()
    };
    let center = rect.center();
    if copied {
        let stroke = egui::Stroke::new(1.6, color);
        ui.painter().line_segment(
            [center + egui::vec2(-4.5, 0.5), center + egui::vec2(-1.2, 3.8)],
            stroke,
        );
        ui.painter().line_segment(
            [center + egui::vec2(-1.2, 3.8), center + egui::vec2(5.2, -3.8)],
            stroke,
        );
    } else {
        let stroke = egui::Stroke::new(1.3, color);
        let back = egui::Rect::from_min_size(center + egui::vec2(-5.0, -5.8), egui::vec2(7.5, 9.2));
        let front = egui::Rect::from_min_size(center + egui::vec2(-2.2, -3.0), egui::vec2(7.5, 9.2));
        ui.painter().rect_stroke(back, 1.5, stroke, egui::StrokeKind::Middle);
        ui.painter().rect_filled(front, 1.5, ui.visuals().panel_fill);
        ui.painter().rect_stroke(front, 1.5, stroke, egui::StrokeKind::Middle);
    }
    response.on_hover_ui(|ui| {
        ui.label(format!("{action_word} {field_name}"));
    })
}

fn credential_secret_field_ui(
    ui: &mut egui::Ui,
    descriptor: &CredentialSecretDescriptor,
    revealed: Option<&CredentialSecretField>,
    pending: bool,
    eye_enabled: bool,
    recently_copied: bool,
) -> Option<CredentialFieldClick> {
    let value = revealed
        .map(|secret| credential_secret_text(secret, true))
        .unwrap_or_else(|| MASKED_CREDENTIAL_VALUE.into());
    let label_width = (ui.available_width() * 0.36).min(148.);
    let mut action = None;
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            egui::vec2(label_width, 0.),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_width(label_width);
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(format!("{} · {:?}", descriptor.name, descriptor.kind))
                            .weak(),
                    )
                    .wrap(),
                );
            },
        );
        let eye =
            credential_secret_eye_button(ui, &descriptor.name, revealed.is_some(), eye_enabled);
        if eye_enabled && eye.clicked() {
            action = Some(CredentialFieldClick::ToggleReveal);
        }
        let copy =
            credential_secret_copy_button(ui, &descriptor.name, recently_copied, eye_enabled);
        if eye_enabled && copy.clicked() {
            action = Some(CredentialFieldClick::Copy);
        }
        let value_width = ui.available_width().max(30.);
        ui.allocate_ui_with_layout(
            egui::vec2(value_width, 0.),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_width(value_width);
                ui.add(
                    egui::Label::new(egui::RichText::new(value).monospace())
                        .selectable(false)
                        .wrap(),
                );
                if pending {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.weak("Fetching...");
                    });
                }
            },
        );
    });
    action
}

fn value_kind(value: &AttributeValue) -> &'static str {
    match value {
        AttributeValue::Text(_) => "Text",
        AttributeValue::Signed(_) => "Signed integer",
        AttributeValue::Unsigned(_) => "Unsigned integer",
        AttributeValue::Float(_) => "Float",
        AttributeValue::Boolean(_) => "Boolean",
        AttributeValue::DateTime(_) => "Date/time (epoch seconds)",
        AttributeValue::Bytes { .. } => "Bytes",
    }
}

fn attribute_value(value: &AttributeValue) -> String {
    match value {
        AttributeValue::Text(text) if text.is_empty() => "Empty string".into(),
        AttributeValue::Float(number) if !number.is_finite() => "Non-finite number".into(),
        AttributeValue::Boolean(value) => if *value { "True" } else { "False" }.into(),
        AttributeValue::DateTime(seconds) => format!("{seconds} (epoch seconds)"),
        _ => value.to_string(), // i64/u64 rendered directly; never round through f64.
    }
}

fn provenance_ui(ui: &mut egui::Ui, source: &ExactProvenance) {
    ui.collapsing(
        format!("Exact provenance · {}", locator_summary(&source.locator)),
        |ui| provenance_fields(ui, source),
    );
}

fn locator_summary(locator: &SourceLocator) -> String {
    match locator {
        SourceLocator::FileOffset { offset, length } => format!(
            "Byte {offset}{}",
            length
                .map(|length| format!(" · {length} bytes"))
                .unwrap_or_default()
        ),
        SourceLocator::SqlRow { table, row_id, .. } => format!("{table} row {row_id}"),
        SourceLocator::Registry {
            key_path,
            value_name,
            ..
        } => format!(
            "{key_path}{}",
            value_name
                .as_ref()
                .map(|value| format!(" · {value}"))
                .unwrap_or_default()
        ),
        SourceLocator::Json { pointer, .. } => pointer.clone(),
        SourceLocator::Artifact {
            artifact_id,
            attribute,
        } => format!(
            "Artifact {artifact_id}{}",
            attribute
                .as_ref()
                .map(|value| format!(" · {value}"))
                .unwrap_or_default()
        ),
        SourceLocator::Other { description } => description.clone(),
    }
}

fn provenance_fields(ui: &mut egui::Ui, source: &ExactProvenance) {
    field(ui, "Source", &source.source_name);
    field(ui, "Source kind", format!("{:?}", source.source_kind));
    if let Some(path) = &source.source_path {
        field(ui, "Source path", path);
    }
    if let Some(id) = source.source_object_id {
        field(ui, "Source object ID", id);
    }
    field(
        ui,
        "Module",
        format!(
            "{}{}",
            source.module_id,
            source
                .module_version
                .as_ref()
                .map(|version| format!(" {version}"))
                .unwrap_or_default()
        ),
    );
    match &source.locator {
        SourceLocator::FileOffset { offset, length } => {
            field(ui, "Byte offset", offset);
            if let Some(length) = length {
                field(ui, "Byte length", length);
            }
        }
        SourceLocator::SqlRow {
            database_path,
            table,
            row_id,
        } => {
            field(ui, "Database", database_path);
            field(ui, "Table", table);
            field(ui, "Row", row_id);
        }
        SourceLocator::Registry {
            hive_path,
            key_path,
            value_name,
        } => {
            field(ui, "Hive", hive_path);
            field(ui, "Registry key", key_path);
            if let Some(name) = value_name {
                field(ui, "Registry value", name);
            }
        }
        SourceLocator::Json {
            source_path,
            pointer,
        } => {
            field(ui, "JSON source", source_path);
            field(ui, "JSON pointer", pointer);
        }
        SourceLocator::Artifact {
            artifact_id,
            attribute,
        } => {
            field(ui, "Artifact ID", artifact_id);
            if let Some(attribute) = attribute {
                field(ui, "Attribute", attribute);
            }
        }
        SourceLocator::Other { description } => field(ui, "Locator", description),
    }
    if let Some(when) = source.observed_at {
        field(ui, "Observed (epoch seconds)", when);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use martyrdom_accounts::{
        AccountStatus, AccountType, CredentialSecretKind, CredentialSecretValue, DataSourceRef,
        ProvenanceSourceKind, Realm, RealmScope, ScopeConfidence,
    };

    fn account(id: &str) -> AccountSummary {
        AccountSummary {
            id: id.into(),
            object_id: Some(9_007_199_254_740_993),
            login_name: Some(id.into()),
            full_name: None,
            account_type: AccountType::User,
            status: AccountStatus::Active,
            primary_identifier: None,
            realm: Realm {
                id: "realm".into(),
                names: vec!["HOST".into()],
                address: None,
                scope: RealmScope::Local,
                scope_confidence: ScopeConfidence::Certain,
                scope_host: None,
            },
            hosts: vec![],
            attribute_count: 1,
            file_count: 1,
            artifact_count: 0,
        }
    }

    fn page<T>(items: Vec<T>, next: Option<&str>, previous: Option<&str>) -> CursorPage<T> {
        CursorPage {
            items,
            next_cursor: next.map(|cursor| OpaqueCursor::new(cursor).unwrap()),
            previous_cursor: previous.map(|cursor| OpaqueCursor::new(cursor).unwrap()),
            total: None,
            as_of: Some("snapshot".into()),
        }
    }

    fn details(id: &str) -> AccountDetails {
        AccountDetails {
            summary: account(id),
            identifiers: vec![],
            created_at: None,
            instances: vec![],
            provenance: vec![],
        }
    }

    fn credential_summary(id: &str, account_id: &str) -> AccountCredentialSummary {
        AccountCredentialSummary {
            id: id.into(),
            credential_kind: "Windows NT hash".into(),
            account_id: account_id.into(),
            sid: Some("S-1-5-21-1-1001".into()),
            username: Some(account_id.into()),
            sensitivity: "secret".into(),
            metadata: std::collections::BTreeMap::from([
                ("source_kind".into(), serde_json::json!("sam")),
                ("state".into(), serde_json::json!("recovered")),
                ("method".into(), serde_json::json!("offline-sam")),
            ]),
            secret_fields: vec![CredentialSecretDescriptor {
                name: "nt_hash".into(),
                kind: CredentialSecretKind::NtHash,
            }],
            observed_at: Some(1_700_000_000),
            data_source: DataSourceRef {
                id: "source".into(),
                name: "Disk image".into(),
            },
            provenance: ExactProvenance {
                source_object_id: Some(42),
                source_kind: ProvenanceSourceKind::Registry,
                source_name: "SAM".into(),
                source_path: Some("Windows/System32/config/SAM".into()),
                module_id: "org.martyrdom.windows.account-secrets".into(),
                module_version: Some("1.0.0".into()),
                locator: SourceLocator::Artifact {
                    artifact_id: id.into(),
                    attribute: Some("nt_hash".into()),
                },
                observed_at: Some(1_700_000_000),
            },
        }
    }

    fn revealed_credential(id: &str, account_id: &str, secret: &str) -> AccountCredential {
        let summary = credential_summary(id, account_id);
        AccountCredential {
            id: summary.id,
            credential_kind: summary.credential_kind,
            account_id: summary.account_id,
            sid: summary.sid,
            username: summary.username,
            sensitivity: summary.sensitivity,
            metadata: summary.metadata,
            secrets: vec![CredentialSecretField {
                name: "nt_hash".into(),
                kind: CredentialSecretKind::NtHash,
                value: CredentialSecretValue::new(serde_json::json!(secret)),
            }],
            observed_at: summary.observed_at,
            data_source: summary.data_source,
            provenance: summary.provenance,
        }
    }

    fn load_account(view: &mut OsAccountsView, source: Option<&str>, id: &str) {
        let search = view.select_scope("case", source).remove(0);
        let detail = view
            .apply_reply(
                &search,
                Ok(OsAccountsResponse::Accounts(page(
                    vec![account(id)],
                    None,
                    None,
                ))),
            )
            .remove(0);
        assert!(
            view.apply_reply(&detail, Ok(OsAccountsResponse::Detail(Some(details(id)))))
                .is_empty()
        );
    }

    #[test]
    fn fences_source_case_and_aba_selection() {
        let mut view = OsAccountsView::new();
        let old = view.select_scope("case-a", Some("disk-a")).remove(0);
        let _ = view.select_scope("case-b", Some("disk-a"));
        let current = view.select_scope("case-a", Some("disk-a")).remove(0);
        assert_ne!(old.generation, current.generation);
        assert!(
            view.apply_reply(
                &old,
                Ok(OsAccountsResponse::Accounts(page(
                    vec![account("old")],
                    None,
                    None
                )))
            )
            .is_empty()
        );
        assert_eq!(view.selected_id(), None);
        let forged = OsAccountsRequest {
            source_id: Some("disk-b".into()),
            ..current.clone()
        };
        assert!(
            view.apply_reply(&forged, Err("wrong source".into()))
                .is_empty()
        );
        let follow_up = view.apply_reply(
            &current,
            Ok(OsAccountsResponse::Accounts(page(
                vec![account("alice")],
                None,
                None,
            ))),
        );
        assert_eq!(follow_up.len(), 1);
        assert_eq!(view.selected_id(), Some("alice"));
    }

    #[test]
    fn exact_query_and_independent_cursor_pages_reject_stale_replies() {
        let mut view = OsAccountsView::new();
        let first = view.select_scope("case", None).remove(0);
        let changed = view.set_search("  alice ", None, None).unwrap().remove(0);
        assert_eq!(view.query.search, "alice");
        assert!(view.apply_reply(&first, Err("old".into())).is_empty());
        let forged = OsAccountsRequest {
            operation: AccountOperation::Search(AccountQuery {
                search: "bob".into(),
                ..view.query.clone()
            }),
            ..changed.clone()
        };
        assert!(
            view.apply_reply(&forged, Err("query mismatch".into()))
                .is_empty()
        );
        let detail = view
            .apply_reply(
                &changed,
                Ok(OsAccountsResponse::Accounts(page(
                    vec![account("alice")],
                    Some("next-accounts"),
                    None,
                ))),
            )
            .remove(0);
        let details = AccountDetails {
            summary: account("alice"),
            identifiers: vec![],
            created_at: None,
            instances: vec![],
            provenance: vec![],
        };
        view.apply_reply(&detail, Ok(OsAccountsResponse::Detail(Some(details))));
        let attr = view.select_tab(AccountTab::Attributes).unwrap();
        assert!(matches!(
            attr.operation,
            AccountOperation::Attributes(AttributeQuery { cursor: None, .. })
        ));
        assert!(
            view.apply_reply(
                &attr,
                Ok(OsAccountsResponse::Associations(page(vec![], None, None)))
            )
            .is_empty()
        );
        view.apply_reply(
            &attr,
            Ok(OsAccountsResponse::Attributes(page(
                vec![],
                Some("next-attributes"),
                None,
            ))),
        );
        let assoc = view.select_tab(AccountTab::Associations).unwrap();
        view.apply_reply(
            &assoc,
            Ok(OsAccountsResponse::Associations(page(
                vec![],
                Some("next-associations"),
                None,
            ))),
        );
        let attr_next = view.next_page(Some(AccountTab::Attributes)).unwrap();
        let assoc_next = view.next_page(Some(AccountTab::Associations)).unwrap();
        let account_next = view.next_page(None).unwrap();
        assert!(matches!(
            attr_next.operation,
            AccountOperation::Attributes(AttributeQuery {
                cursor: Some(_),
                ..
            })
        ));
        assert!(matches!(
            assoc_next.operation,
            AccountOperation::Associations(AssociationQuery {
                cursor: Some(_),
                ..
            })
        ));
        assert!(matches!(
            account_next.operation,
            AccountOperation::Search(AccountQuery {
                cursor: Some(_),
                ..
            })
        ));
        assert!(
            view.apply_reply(&attr_next, Err("old account".into()))
                .is_empty()
        );
        assert!(view.attributes.error.is_none());
        assert_eq!(view.selected_id(), None);
    }

    #[test]
    fn refresh_keeps_selected_account_when_still_on_page() {
        let mut view = OsAccountsView::new();
        let initial = view.select_scope("case", Some("source")).remove(0);
        view.apply_reply(
            &initial,
            Ok(OsAccountsResponse::Accounts(page(
                vec![account("a"), account("b")],
                None,
                None,
            ))),
        );
        let detail_b = view.select_account("b").unwrap();
        let refresh = view.retry(None).unwrap();
        assert!(
            view.apply_reply(
                &refresh,
                Ok(OsAccountsResponse::Accounts(page(
                    vec![account("a"), account("b")],
                    None,
                    None,
                ))),
            )
            .is_empty()
        );
        assert_eq!(view.selected_id(), Some("b"));
        assert_eq!(view.detail_pending.as_ref(), Some(&detail_b));
    }

    #[test]
    fn same_scope_refresh_preserves_selection_until_current_page_resolves() {
        let mut view = OsAccountsView::new();
        let initial = view.select_scope("case", Some("source")).remove(0);
        view.apply_reply(
            &initial,
            Ok(OsAccountsResponse::Accounts(page(
                vec![account("a"), account("b")],
                None,
                None,
            ))),
        );
        let stale_detail = view.select_account("b").unwrap();
        let refresh = view.refresh().remove(0);
        assert_eq!(view.selected_id(), Some("b"));
        assert_eq!(view.accounts.page.as_ref().unwrap().items.len(), 2);
        assert!(
            view.refresh().is_empty(),
            "repeated refresh must not replace a pending request"
        );
        assert!(
            view.apply_reply(
                &refresh,
                Ok(OsAccountsResponse::Accounts(page(
                    vec![account("a")],
                    None,
                    None
                ))),
            )
            .iter()
            .any(|request| matches!(request.operation, AccountOperation::Detail { .. }))
        );
        assert_eq!(view.selected_id(), Some("a"));
        assert!(
            view.apply_reply(&stale_detail, Err("stale".into()))
                .is_empty()
        );
        assert!(view.detail_error.is_none());
    }

    #[test]
    fn same_scope_refresh_reloads_retained_account_detail() {
        let mut view = OsAccountsView::new();
        let initial = view.select_scope("case", Some("source")).remove(0);
        view.apply_reply(
            &initial,
            Ok(OsAccountsResponse::Accounts(page(
                vec![account("a"), account("b")],
                None,
                None,
            ))),
        );
        let old_detail = view.select_account("b").unwrap();
        let refresh = view.refresh().remove(0);
        let next = view.apply_reply(
            &refresh,
            Ok(OsAccountsResponse::Accounts(page(
                vec![account("a"), account("b")],
                None,
                None,
            ))),
        );
        assert_eq!(view.selected_id(), Some("b"));
        assert_eq!(next.len(), 1);
        assert!(
            matches!(&next[0].operation, AccountOperation::Detail { account_id } if account_id == "b")
        );
        assert_ne!(next[0], old_detail);
        assert!(view.apply_reply(&old_detail, Err("old".into())).is_empty());
        assert!(view.detail_error.is_none());
        assert_eq!(view.detail_pending.as_ref(), next.first());
    }

    #[test]
    fn account_a_to_b_to_a_does_not_accept_first_a_detail() {
        let mut view = OsAccountsView::new();
        let search = view.select_scope("case", Some("source")).remove(0);
        let first_a = view
            .apply_reply(
                &search,
                Ok(OsAccountsResponse::Accounts(page(
                    vec![account("a"), account("b")],
                    None,
                    None,
                ))),
            )
            .remove(0);
        let b = view.select_account("b").unwrap();
        let second_a = view.select_account("a").unwrap();
        assert_ne!(first_a.generation, second_a.generation);
        assert!(
            view.apply_reply(
                &first_a,
                Ok(OsAccountsResponse::Detail(Some(AccountDetails {
                    summary: account("a"),
                    identifiers: vec![],
                    created_at: None,
                    instances: vec![],
                    provenance: vec![],
                }))),
            )
            .is_empty()
        );
        assert!(view.apply_reply(&b, Err("stale b".into())).is_empty());
        assert!(view.details.is_none());
        assert!(view.detail_error.is_none());
        assert_eq!(view.detail_pending.as_ref(), Some(&second_a));
    }

    #[test]
    fn limits_preserve_large_typed_integers_and_retry_errors() {
        let mut view = OsAccountsView::new();
        let first = view.select_scope("case", Some("disk")).remove(0);
        assert_eq!(
            view.set_page_size(u16::MAX)[0].operation,
            AccountOperation::Search(AccountQuery {
                limit: MAX_PAGE_LIMIT,
                ..AccountQuery::default()
            })
        );
        let current = view.set_page_size(2).remove(0);
        assert!(view.apply_reply(&first, Err("obsolete".into())).is_empty());
        view.apply_reply(&current, Err("storage unavailable".into()));
        assert_eq!(view.accounts.error.as_deref(), Some("storage unavailable"));
        let retry = view.retry(None).unwrap();
        assert!(retry.generation > current.generation);
        assert_eq!(
            attribute_value(&AttributeValue::Unsigned(u64::MAX)),
            u64::MAX.to_string()
        );
        assert_eq!(
            attribute_value(&AttributeValue::Signed(i64::MIN)),
            i64::MIN.to_string()
        );
        assert_eq!(
            account("alice").object_id.unwrap().to_string(),
            "9007199254740993"
        );
        assert!(view.set_search(&"é".repeat(257), None, None).is_err());
        assert_eq!(view.query.search, "");
    }

    #[test]
    fn credential_request_is_source_scoped_and_values_are_masked_by_default() {
        let mut view = OsAccountsView::new();
        load_account(&mut view, Some("source"), "alice");
        let request = view.select_tab(AccountTab::Credentials).unwrap();
        assert_eq!(request.case_id, "case");
        assert_eq!(request.source_id.as_deref(), Some("source"));
        assert!(matches!(
            &request.operation,
            AccountOperation::Credentials(CredentialQuery {
                account_id,
                cursor: None,
                limit: 50,
            }) if account_id == "alice"
        ));
        let row = credential_summary("credential-a", "alice");
        let summary = credential_summary_label(&row);
        assert!(summary.contains("Kind: Windows NT hash"));
        assert!(summary.contains("State: recovered"));
        assert!(summary.contains("Method: offline-sam"));
        assert!(!summary.contains("SECRET-SENTINEL"));
        assert_eq!(row.secret_fields.len(), 1);
        let exact = revealed_credential("credential-a", "alice", "SECRET-SENTINEL");
        assert_eq!(
            credential_secret_text(&exact.secrets[0], false),
            MASKED_CREDENTIAL_VALUE
        );
        assert!(!credential_secret_text(&exact.secrets[0], false).contains("SECRET-SENTINEL"));
        assert_eq!(
            credential_secret_text(&exact.secrets[0], true),
            "SECRET-SENTINEL"
        );
        view.apply_reply(
            &request,
            Ok(OsAccountsResponse::Credentials(page(vec![row], None, None))),
        );
        assert_eq!(view.selected_credential_id.as_deref(), Some("credential-a"));
        assert!(!view.selected_credential_revealed());
    }

    #[test]
    fn every_typed_secret_alias_uses_the_same_reveal_gate() {
        for name in [
            "nlkm_key",
            "machine_account_password_hex",
            "nt_hash_history",
            "lm_hash_history",
            "dcc2",
            "cached_domain_verifier",
            "password_hint",
            "credhist_key",
            "masterkey",
            "vault_value",
            "credential_value",
            "security_answer",
            "security_answer_verifier",
        ] {
            let sentinel = format!("{name}-SECRET-SENTINEL");
            let value = if name.ends_with("_history") {
                serde_json::json!([sentinel, "SECOND-HISTORY-SENTINEL"])
            } else {
                serde_json::json!(sentinel)
            };
            let field = CredentialSecretField {
                name: name.into(),
                kind: CredentialSecretKind::Other,
                value: CredentialSecretValue::new(value),
            };
            assert_eq!(
                credential_secret_text(&field, false),
                MASKED_CREDENTIAL_VALUE
            );
            assert!(!credential_secret_text(&field, false).contains("SENTINEL"));
            assert!(credential_secret_text(&field, true).contains("SENTINEL"));
        }
    }

    #[test]
    fn credential_reveal_is_exact_current_row_only_and_resets_on_context_changes() {
        let mut view = OsAccountsView::new();
        load_account(&mut view, Some("source"), "alice");
        let request = view.select_tab(AccountTab::Credentials).unwrap();
        view.apply_reply(
            &request,
            Ok(OsAccountsResponse::Credentials(page(
                vec![
                    credential_summary("credential-a", "alice"),
                    credential_summary("credential-b", "alice"),
                ],
                None,
                None,
            ))),
        );
        let reveal_a = view.reveal_selected_credential().unwrap();
        assert!(matches!(
            &reveal_a.operation,
            AccountOperation::RevealCredential {
                account_id,
                credential_id,
            } if account_id == "alice" && credential_id == "credential-a"
        ));
        view.apply_reply(
            &reveal_a,
            Ok(OsAccountsResponse::RevealedCredential(Some(
                revealed_credential("credential-a", "alice", "A-SECRET"),
            ))),
        );
        assert!(view.selected_credential_revealed());
        assert!(view.select_credential("credential-b"));
        assert!(!view.selected_credential_revealed());

        let reveal_b = view.reveal_selected_credential().unwrap();
        view.apply_reply(
            &reveal_b,
            Ok(OsAccountsResponse::RevealedCredential(Some(
                revealed_credential("credential-b", "alice", "B-SECRET"),
            ))),
        );
        assert!(view.selected_credential_revealed());
        assert!(view.select_tab(AccountTab::Overview).is_none());
        assert!(!view.selected_credential_revealed());
        assert!(view.select_tab(AccountTab::Credentials).is_none());
        assert!(view.reveal_selected_credential().is_some());
        assert!(view.select_scope("case", Some("other-source")).len() == 1);
        assert!(view.selected_credential_id.is_none());
        assert!(!view.selected_credential_revealed());
        assert!(view.credential_reveal_pending.is_none());
    }

    #[test]
    fn credential_reveal_retains_only_the_eye_selected_hash_field() {
        let mut view = OsAccountsView::new();
        load_account(&mut view, Some("source"), "alice");
        let list = view.select_tab(AccountTab::Credentials).unwrap();
        let mut summary = credential_summary("credential-a", "alice");
        summary.secret_fields.push(CredentialSecretDescriptor {
            name: "lm_hash".into(),
            kind: CredentialSecretKind::LmHash,
        });
        view.apply_reply(
            &list,
            Ok(OsAccountsResponse::Credentials(page(
                vec![summary],
                None,
                None,
            ))),
        );

        let reveal_lm = view
            .reveal_selected_credential_field("lm_hash")
            .expect("LM hash descriptor must be revealable");
        assert_eq!(view.credential_reveal_field.as_deref(), Some("lm_hash"));
        let mut exact = revealed_credential("credential-a", "alice", "NT-SENTINEL");
        exact.secrets.push(CredentialSecretField {
            name: "lm_hash".into(),
            kind: CredentialSecretKind::LmHash,
            value: CredentialSecretValue::new(serde_json::json!("LM-SENTINEL")),
        });
        view.apply_reply(
            &reveal_lm,
            Ok(OsAccountsResponse::RevealedCredential(Some(exact))),
        );
        assert!(view.selected_credential_revealed());
        let retained = view.revealed_credential.as_ref().unwrap();
        assert_eq!(retained.secrets.len(), 1);
        assert_eq!(retained.secrets[0].name, "lm_hash");
        assert_eq!(
            credential_secret_text(&retained.secrets[0], true),
            "LM-SENTINEL"
        );

        view.clear_credential_reveal();
        assert!(view.revealed_credential.is_none());
        assert!(view.credential_reveal_field.is_none());
        let reveal_nt = view
            .reveal_selected_credential_field("nt_hash")
            .expect("NT hash descriptor must be revealable");
        view.apply_reply(
            &reveal_nt,
            Ok(OsAccountsResponse::RevealedCredential(Some(
                revealed_credential("credential-a", "alice", "NT-SENTINEL"),
            ))),
        );
        assert_eq!(
            view.revealed_credential.as_ref().unwrap().secrets[0].name,
            "nt_hash"
        );
        assert!(
            view.reveal_selected_credential_field("undeclared_secret")
                .is_none()
        );
        assert!(view.revealed_credential.is_none());
    }

    #[test]
    fn credential_reveal_reply_is_discarded_after_hide_row_change_or_scope_change() {
        let mut view = OsAccountsView::new();
        load_account(&mut view, Some("source"), "alice");
        let list = view.select_tab(AccountTab::Credentials).unwrap();
        view.apply_reply(
            &list,
            Ok(OsAccountsResponse::Credentials(page(
                vec![
                    credential_summary("credential-a", "alice"),
                    credential_summary("credential-b", "alice"),
                ],
                None,
                None,
            ))),
        );

        let hidden = view.reveal_selected_credential().unwrap();
        view.clear_credential_reveal();
        assert!(
            view.apply_reply(
                &hidden,
                Ok(OsAccountsResponse::RevealedCredential(Some(
                    revealed_credential("credential-a", "alice", "HIDDEN-SECRET"),
                )))
            )
            .is_empty()
        );
        assert!(view.revealed_credential.is_none());

        let old_row = view.reveal_selected_credential().unwrap();
        assert!(view.select_credential("credential-b"));
        assert!(
            view.apply_reply(
                &old_row,
                Ok(OsAccountsResponse::RevealedCredential(Some(
                    revealed_credential("credential-a", "alice", "OLD-ROW-SECRET"),
                )))
            )
            .is_empty()
        );
        assert!(view.revealed_credential.is_none());

        let old_scope = view.reveal_selected_credential().unwrap();
        assert_eq!(view.select_scope("case", Some("other-source")).len(), 1);
        assert!(
            view.apply_reply(
                &old_scope,
                Ok(OsAccountsResponse::RevealedCredential(Some(
                    revealed_credential("credential-b", "alice", "OLD-SCOPE-SECRET"),
                )))
            )
            .is_empty()
        );
        assert!(view.revealed_credential.is_none());
    }

    #[test]
    fn mismatched_exact_reveal_is_rejected_and_error_clears_on_hide() {
        let mut view = OsAccountsView::new();
        load_account(&mut view, Some("source"), "alice");
        let list = view.select_tab(AccountTab::Credentials).unwrap();
        view.apply_reply(
            &list,
            Ok(OsAccountsResponse::Credentials(page(
                vec![credential_summary("credential-a", "alice")],
                None,
                None,
            ))),
        );
        let reveal = view.reveal_selected_credential().unwrap();
        view.apply_reply(
            &reveal,
            Ok(OsAccountsResponse::RevealedCredential(Some(
                revealed_credential("different-row", "alice", "WRONG-SECRET"),
            ))),
        );
        assert!(view.revealed_credential.is_none());
        assert_eq!(
            view.credential_reveal_error.as_deref(),
            Some("Credential reveal identity did not match the selected row.")
        );
        view.clear_credential_reveal();
        assert!(view.credential_reveal_error.is_none());
    }

    #[test]
    fn credential_pages_fence_stale_replies_and_reset_reveal_on_pagination() {
        let mut view = OsAccountsView::new();
        load_account(&mut view, Some("source"), "alice");
        let first = view.select_tab(AccountTab::Credentials).unwrap();
        assert!(view.credentials.pending.is_some());
        assert!(
            view.apply_reply(
                &first,
                Ok(OsAccountsResponse::Attributes(page(vec![], None, None)))
            )
            .is_empty()
        );
        assert_eq!(view.credentials.pending.as_ref(), Some(&first));
        view.apply_reply(
            &first,
            Ok(OsAccountsResponse::Credentials(page(
                vec![credential_summary("credential-a", "alice")],
                Some("next-credentials"),
                None,
            ))),
        );
        let reveal = view.reveal_selected_credential().unwrap();
        let next = view.next_page(Some(AccountTab::Credentials)).unwrap();
        assert!(matches!(
            &next.operation,
            AccountOperation::Credentials(CredentialQuery {
                account_id,
                cursor: Some(_),
                ..
            }) if account_id == "alice"
        ));
        assert!(view.selected_credential_id.is_none());
        assert!(!view.selected_credential_revealed());
        assert!(view.credential_reveal_pending.is_none());
        assert!(
            view.apply_reply(
                &reveal,
                Ok(OsAccountsResponse::RevealedCredential(Some(
                    revealed_credential("credential-a", "alice", "SECRET"),
                )))
            )
            .is_empty()
        );
        assert!(view.apply_reply(&first, Err("stale".into())).is_empty());
        assert!(view.credentials.error.is_none());
        view.apply_reply(&next, Err("credential storage unavailable".into()));
        assert_eq!(
            view.credentials.error.as_deref(),
            Some("credential storage unavailable")
        );
        let retry = view.retry(Some(AccountTab::Credentials)).unwrap();
        assert_eq!(retry.source_id.as_deref(), Some("source"));
        assert!(retry.generation > next.generation);
    }

    #[test]
    fn oversized_credential_page_is_rejected_without_selecting_a_secret() {
        let mut view = OsAccountsView::new();
        load_account(&mut view, None, "alice");
        view.set_page_size(1);
        // Complete the page-size account search and detail so the credential
        // request inherits the same one-row bound.
        let search = view.accounts.pending.clone().unwrap();
        let detail = view
            .apply_reply(
                &search,
                Ok(OsAccountsResponse::Accounts(page(
                    vec![account("alice")],
                    None,
                    None,
                ))),
            )
            .remove(0);
        view.apply_reply(
            &detail,
            Ok(OsAccountsResponse::Detail(Some(details("alice")))),
        );
        let request = view.select_tab(AccountTab::Credentials).unwrap();
        view.apply_reply(
            &request,
            Ok(OsAccountsResponse::Credentials(page(
                vec![
                    credential_summary("credential-a", "alice"),
                    credential_summary("credential-b", "alice"),
                ],
                None,
                None,
            ))),
        );
        assert_eq!(
            view.credentials.error.as_deref(),
            Some("Credential page exceeded the requested bound.")
        );
        assert!(view.credentials.page.is_none());
        assert!(view.selected_credential_id.is_none());
        assert!(!view.selected_credential_revealed());
    }

    #[test]
    fn same_scope_refresh_preserves_revealed_credential_while_present() {
        let mut view = OsAccountsView::new();
        load_account(&mut view, Some("source"), "alice");
        let list = view.select_tab(AccountTab::Credentials).unwrap();
        view.apply_reply(
            &list,
            Ok(OsAccountsResponse::Credentials(page(
                vec![credential_summary("credential-a", "alice")],
                None,
                None,
            ))),
        );
        let reveal = view.reveal_selected_credential().unwrap();
        view.apply_reply(
            &reveal,
            Ok(OsAccountsResponse::RevealedCredential(Some(
                revealed_credential("credential-a", "alice", "KEEP-VISIBLE"),
            ))),
        );
        assert!(view.selected_credential_revealed());

        // Background live refresh of the same scope and account keeps the value revealed.
        let search = view.refresh().remove(0);
        assert!(view.selected_credential_revealed());
        let detail = view
            .apply_reply(
                &search,
                Ok(OsAccountsResponse::Accounts(page(
                    vec![account("alice")],
                    None,
                    None,
                ))),
            )
            .remove(0);
        assert!(view.selected_credential_revealed());
        let creds = view
            .apply_reply(
                &detail,
                Ok(OsAccountsResponse::Detail(Some(details("alice")))),
            )
            .remove(0);
        assert!(view.selected_credential_revealed());
        view.apply_reply(
            &creds,
            Ok(OsAccountsResponse::Credentials(page(
                vec![credential_summary("credential-a", "alice")],
                None,
                None,
            ))),
        );
        assert!(view.selected_credential_revealed());

        // Copy-icon click on a masked credential field fetches and queues clipboard text without uncensoring.
        view.clear_credential_reveal();
        assert!(!view.selected_credential_revealed());
        let copy_req = view.copy_selected_credential_field("nt_hash").unwrap();
        view.apply_reply(
            &copy_req,
            Ok(OsAccountsResponse::RevealedCredential(Some(
                revealed_credential("credential-a", "alice", "CLIPBOARD-ONLY"),
            ))),
        );
        assert_eq!(
            view.take_pending_clipboard().as_deref(),
            Some("CLIPBOARD-ONLY")
        );
        assert!(!view.selected_credential_revealed());
    }

    #[test]
    fn credential_secret_controls_render_left_of_masked_value() {
        let descriptor = CredentialSecretDescriptor {
            name: "nt_hash".into(),
            kind: CredentialSecretKind::NtHash,
        };
        for width in [520.0_f32, 280.0_f32] {
            let ctx = egui::Context::default();
            ctx.enable_accesskit();
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 200.0),
                )),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    let _ = credential_secret_field_ui(ui, &descriptor, None, false, true, false);
                });
            });
            output.textures_delta.clear();
            let mut mask_x = None;
            for shape in &output.shapes {
                if let egui::epaint::Shape::Text(text) = &shape.shape {
                    if text.galley.text().contains(MASKED_CREDENTIAL_VALUE) {
                        mask_x = Some(text.pos.x);
                    }
                }
            }
            let mut eye_x = None;
            let mut copy_x = None;
            let tree = output
                .platform_output
                .accesskit_update
                .as_ref()
                .expect("accesskit update present");
            for (_, node) in &tree.nodes {
                let Some(bounds) = node.bounds() else {
                    continue;
                };
                if node.label() == Some("Reveal nt_hash") {
                    eye_x = Some(bounds.x0 as f32);
                } else if node.label() == Some("Copy nt_hash") {
                    copy_x = Some(bounds.x0 as f32);
                }
            }
            let mask_x = mask_x.expect("masked value text rendered");
            let eye_x = eye_x.expect("Reveal button rendered");
            let copy_x = copy_x.expect("Copy button rendered");
            assert!(
                eye_x < copy_x && copy_x < mask_x,
                "expected Reveal ({eye_x}) < Copy ({copy_x}) < masked value ({mask_x}) at width={width}"
            );
        }
    }
}

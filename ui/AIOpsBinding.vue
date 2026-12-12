<template>
  <IBox title="PersonalSecurity.AIOps">
    <section v-loading="loading" class="aiops-binding">
      <h4>{{ $t('AIOpsBinding.account') }} {{ $store.state.users.profile.username }}</h4>
      <p>{{ $t('AIOpsBinding.' + status) }}</p>
      <el-alert
        v-if="notice"
        :title="$t('AIOpsBinding.' + notice)"
        type="warning"
        :closable="false"
      />
      <div class="binding-actions">
        <el-button v-if="status === 'available'" type="primary" :loading="busy" @click="start">
          {{ $t('AIOpsBinding.button') }}
        </el-button>
        <el-button v-if="status === 'unavailable'" @click="refresh">{{ $t('Refresh') }}</el-button>
        <el-button v-if="status === 'need_mfa'" type="primary" @click="setup">
          {{ $t('SetMFA') }}
        </el-button>
      </div>
    </section>
  </IBox>
</template>
<script>
import IBox from '@/components/Common/IBox/index.vue'

const endpoint = '/api/v1/authentication/aiops-binding/'

export default {
  components: { IBox },
  data() {
    return { loading: false, busy: false, status: 'loading', notice: '' }
  },
  activated() {
    this.refresh()
  },
  methods: {
    setup() {
      window.location.assign('/core/auth/profile/mfa/')
    },
    async refresh() {
      this.loading = true
      const result = this.$route.query.binding
      this.notice = ['cancelled', 'expired', 'failed', 'conflict'].includes(result) ? result : ''
      try {
        const { status } = await this.$axios.get(endpoint, { disableFlashErrorMsg: true })
        this.status = status
      } catch {
        this.status = 'unavailable'
      } finally {
        this.loading = false
      }
    },
    async start() {
      this.busy = true
      this.notice = ''
      try {
        const { url, status } = await this.$axios.post(endpoint, {}, { disableFlashErrorMsg: true })
        if (url) window.location.assign(url)
        else this.status = status
      } catch (err) {
        if (err.response?.status !== 412) this.notice = 'failed'
      } finally {
        this.busy = false
      }
    }
  }
}
</script>
<style scoped>
.aiops-binding {
  max-width: 660px;
  padding: 4px 0;
}
.aiops-binding h4 {
  font-size: 15px;
  margin: 0;
}
.aiops-binding p {
  margin: 10px 0 0;
  color: var(--el-text-color-regular);
  line-height: 1.8;
}
.aiops-binding .el-alert,
.binding-actions:not(:empty) {
  margin-top: 16px;
}
</style>
